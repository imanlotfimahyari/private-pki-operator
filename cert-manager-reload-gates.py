"""Run python3 cert-manager-reload-gates.py with Docker, kind, kubectl and Helm.

Use a disposable cluster, two synthetic CAs and a real trust-manager Bundle.
TLS handshakes run locally with the observed ConfigMap and Secret data. The
harness controls issuance and retirement. Neither controller enforces these
application checks. No external PKI, operator or pre-existing cluster needed.
Adapted from ci/private-pki-operator/hack/test-harness/delayed-reload.py.
"""

import base64
import concurrent.futures
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import uuid


TRUST_NS = "cert-manager"
WORKLOAD_NS = "pki-reload-test"
LEAF = "reload-leaf"
BUNDLE = "reload-trust"
HOST = "reload.example.test"
BUNDLE_KEY = "ca.crt"


def resource(api_version, kind, name, namespace=None, **fields):
    metadata = {"name": name}
    if namespace:
        metadata["namespace"] = namespace
    return {"apiVersion": api_version, "kind": kind, "metadata": metadata, **fields}


def certificate(name, namespace, issuer, issuer_kind, duration, is_ca=False):
    spec = {
        "secretName": name,
        "duration": duration,
        "privateKey": {"algorithm": "ECDSA", "rotationPolicy": "Always"},
        "issuerRef": {"name": issuer, "kind": issuer_kind, "group": "cert-manager.io"},
        "isCA": is_ca,
    }
    spec.update({"commonName": name} if is_ca else {"dnsNames": [HOST]})
    return resource("cert-manager.io/v1", "Certificate", name, namespace, spec=spec)


def anchors(pem):
    certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
    return {ssl.PEM_cert_to_DER_cert(cert) for cert in certs}


def client_context(pem):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=pem)
    return context


def server_context(workdir, cert, key):
    cert_path = workdir / "server.pem"
    key_path = workdir / "server.key"
    cert_path.write_text(cert)
    key_path.touch(mode=0o600)
    key_path.write_text(key)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return context


def check_handshake(client, server, *, trusted):
    def respond(sock):
        with server.wrap_socket(sock, server_side=True) as conn:
            conn.sendall(b"x")

    left, right = socket.socketpair()
    with left, right, concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        left.settimeout(5)
        right.settimeout(5)
        response = pool.submit(respond, left)
        try:
            with client.wrap_socket(right, server_hostname=HOST) as conn:
                if conn.recv(1) != b"x":
                    raise RuntimeError("The TLS server sent an unexpected reply")
        except ssl.SSLCertVerificationError as client_error:
            if trusted or client_error.verify_code not in (19, 20, 21):
                raise
            try:
                response.result()
            except ssl.SSLError:
                return
            raise RuntimeError("The TLS server unexpectedly completed the rejected handshake")
        response.result()
        if not trusted:
            raise RuntimeError("The handshake accepted a chain issued by an untrusted CA")


def wait_for(description, poll, timeout=180):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = poll()
        if value is not None:
            return value
        time.sleep(1)
    raise RuntimeError(f"Timed out waiting for {description}")


class Cluster:
    def __init__(self, workdir):
        self.name = f"pki-reload-{uuid.uuid4().hex[:8]}"
        self.kubeconfig = workdir / "kubeconfig"
        self.env = {**os.environ, "KUBECONFIG": str(self.kubeconfig)}

    def run(self, *args, data=None, capture=False, cwd=None, timeout=360):
        return subprocess.run(
            args, input=data, text=True, check=True, stdout=subprocess.PIPE if capture else None,
            env=self.env, cwd=cwd, timeout=timeout,
        ).stdout

    def apply(self, *objects):
        self.run("kubectl", "apply", "-f", "-",
                 data=json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))

    def get(self, kind, name, namespace=None):
        scope = ("-n", namespace) if namespace else ()
        return json.loads(self.run("kubectl", *scope, "get", kind, name, "-o", "json",
                                   "--ignore-not-found", "--request-timeout=8s", capture=True) or "null")

    def secret(self, name, namespace, *keys):
        secret = self.get("secret", name, namespace)
        if secret is None:
            return None
        return tuple(base64.b64decode(secret["data"][key]).decode() for key in keys)

    def bundle(self):
        return self.get("configmap", BUNDLE, WORKLOAD_NS)

    def install(self):
        self.run("kind", "create", "cluster", "--name", self.name, "--kubeconfig",
                 str(self.kubeconfig), "--wait", "180s")
        self.run("helm", "install", "cert-manager", "oci://quay.io/jetstack/charts/cert-manager",
                 "--version", "v1.21.1", "--namespace", TRUST_NS, "--create-namespace",
                 "--set", "crds.enabled=true", "--wait", "--timeout", "4m")
        self.run("helm", "install", "trust-manager", "oci://quay.io/jetstack/charts/trust-manager",
                 "--version", "v0.24.0", "--namespace", TRUST_NS,
                 "--set", f"app.trust.namespace={TRUST_NS}", "--wait", "--timeout", "4m")


def exercise(cluster, workdir):
    a, b = 'root-a', 'root-b'
    ns = resource('v1', 'Namespace', WORKLOAD_NS)
    ns['metadata']['labels'] = {'pki-reload-test': 'enabled'}
    cluster.apply(ns, resource('cert-manager.io/v1', 'Issuer', 'self', TRUST_NS,
                               spec={'selfSigned': {}}))
    roots = {}
    for name in (a, b):
        cluster.apply(certificate(name, TRUST_NS, 'self', 'Issuer', '720h', is_ca=True))
        cluster.run('kubectl', '-n', TRUST_NS, 'wait', 'certificate', name,
                    '--for=condition=Ready', '--timeout=150s')
        roots[name], = cluster.secret(name, TRUST_NS, 'tls.crt')
        cluster.apply(resource('cert-manager.io/v1', 'ClusterIssuer', name,
                               spec={'ca': {'secretName': name}}))
    if len(anchors(roots[a]) | anchors(roots[b])) != 2:
        raise RuntimeError('Expected two distinct root certificates')

    def trust(*names):
        cluster.apply(resource('trust.cert-manager.io/v1alpha1', 'Bundle', BUNDLE, spec={
            'sources': [{'secret': {'name': name, 'key': 'tls.crt'}} for name in names],
            'target': {'configMap': {'key': BUNDLE_KEY}, 'namespaceSelector': {
                'matchLabels': {'pki-reload-test': 'enabled'}}},
        }))
        expected = set().union(*(anchors(roots[name]) for name in names))

        def distributed():
            pem = (cluster.bundle() or {}).get('data', {}).get(BUNDLE_KEY, '')
            if anchors(pem) == expected:
                return client_context(pem)

        return wait_for('exact target CA set ' + ', '.join(names), distributed)

    def issue(name, issuer, previous=None):
        cluster.apply(certificate(name, WORKLOAD_NS, issuer, 'ClusterIssuer', '24h'))

        def issued():
            pair = cluster.secret(name, WORKLOAD_NS, 'tls.crt', 'tls.key')
            if pair and anchors(pair[0]) != previous:
                return pair

        chain, key = wait_for('issuance of ' + name, issued)
        context = server_context(workdir, chain, key)
        check_handshake(client_context(roots[issuer]), context, trusted=True)
        return context, anchors(chain)

    cached = trust(a)
    old, fingerprint = issue(LEAF, a)
    canary, _ = issue('next-canary', b)
    check_handshake(cached, old, trusted=True)
    overlap = trust(a, b)
    check_handshake(cached, canary, trusted=False)
    check_handshake(cached, old, trusted=True)
    print('PASS 1 - A+B distributed, cached client still rejects B canary and accepts A')

    # Simulate an interrupted rollout by reverting distribution before switching.
    rolled_back = trust(a)
    check_handshake(rolled_back, old, trusted=True)
    check_handshake(rolled_back, canary, trusted=False)
    if anchors(cluster.secret(LEAF, WORKLOAD_NS, 'tls.crt')[0]) != fingerprint:
        raise RuntimeError('Serving chain changed during rollback')
    print('PASS 2 - pre-switch rollback to A preserves the original serving chain')

    overlap = trust(a, b)
    check_handshake(overlap, old, trusted=True)
    check_handshake(overlap, canary, trusted=True)
    print('PASS 3 - reloaded client accepts A and B before switching the leaf issuer')
    new, _ = issue(LEAF, b, fingerprint)
    check_handshake(cached, new, trusted=False)
    for replica in (old, new):
        check_handshake(overlap, replica, trusted=True)
    only_b = client_context(roots[b])
    check_handshake(only_b, old, trusted=False)
    check_handshake(only_b, new, trusted=True)
    print('PASS 4 - overlap hides one stale server, B-only probes distinguish both replicas')

    reloaded = server_context(workdir, *cluster.secret(LEAF, WORKLOAD_NS, 'tls.crt', 'tls.key'))
    for replica in (reloaded, new):
        check_handshake(only_b, replica, trusted=True)
    final = trust(b)
    for replica in (reloaded, new):
        check_handshake(final, replica, trusted=True)
    check_handshake(final, old, trusted=False)
    check_handshake(overlap, old, trusted=True)
    print('PASS 5 - B-only trust rejects archived A, cached overlap still accepts A')


def main():
    missing = [tool for tool in ('docker', 'kind', 'kubectl', 'helm') if not shutil.which(tool)]
    if missing:
        raise SystemExit('Missing tools ' + ', '.join(missing))
    with tempfile.TemporaryDirectory(prefix='reload-gates-') as directory:
        workdir = Path(directory)
        cluster = Cluster(workdir)
        try:
            cluster.install()
            exercise(cluster, workdir)
        finally:
            cluster.run('kind', 'delete', 'cluster', '--name', cluster.name, timeout=90)


if __name__ == '__main__':
    main()
