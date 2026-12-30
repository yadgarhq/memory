"""THE embed HOP (plans/the-memory-module.md M19): the embedding worker's dial.

ADR-1851 step 1: `embed.host` and `embed.port` have no default and are not yet
required. The parent deploys no `embed` yet, so the default render carries no
EMBED_* dial and no EMBEDDING_INTERVAL_SECONDS, and memory boots with the worker
off. `embed.host` renders the whole block. The hop adds no egress rule:
module egress policies are declined, and `embed` admits `memory` in its own
`networkPolicy.clients` (P8).
"""

from __future__ import annotations

from test_render_checks import CHART, objects, render

NAMED = ("--set", "embed.host=embed", "--set", "embed.port=50051")
HOP_VARS = (
    "EMBED_HOST",
    "EMBED_PORT",
    "EMBED_REQUEST_TIMEOUT_SECONDS",
    "EMBEDDING_INTERVAL_SECONDS",
    "EMBED_TLS_ENABLED",
)


def env_of(stdout: str) -> dict[str, str]:
    deployments = [o for o in objects(stdout) if o["kind"] == "Deployment"]
    assert len(deployments) == 1
    container = deployments[0]["spec"]["template"]["spec"]["containers"][0]
    return {e["name"]: e.get("value") for e in container["env"]}


def test_the_default_render_has_no_embed_dial():
    bare = render(CHART)
    assert bare.returncode == 0, bare.stderr
    env = env_of(bare.stdout)
    assert not [name for name in env if name.startswith("EMBED")], env


def test_a_host_renders_every_hop_variable_at_the_chart_values():
    named = render(CHART, *NAMED)
    assert named.returncode == 0, named.stderr
    env = env_of(named.stdout)
    for var in HOP_VARS:
        assert var in env, var
    assert env["EMBED_HOST"] == "embed"
    assert env["EMBED_PORT"] == "50051"
    assert env["EMBED_REQUEST_TIMEOUT_SECONDS"] == "14"
    assert env["EMBEDDING_INTERVAL_SECONDS"] == "30"
    assert env["EMBED_TLS_ENABLED"] == "0"
    assert "EMBED_TLS_CA_FILE" not in env


def test_tls_and_a_client_leaf_render_their_files_and_mounts():
    named = render(
        CHART,
        *NAMED,
        "--set",
        "embed.tls.enabled=true",
        "--set",
        "embed.tls.clientCertSecret=memory-embed-client",
    )
    assert named.returncode == 0, named.stderr
    env = env_of(named.stdout)
    assert env["EMBED_TLS_ENABLED"] == "1"
    assert env["EMBED_TLS_CA_FILE"] == "/var/run/config/embed-ca/ca.pem"
    assert env["EMBED_TLS_CLIENT_CERT_FILE"] == "/var/run/secrets/embed-client-cert/client.crt"
    assert env["EMBED_TLS_CLIENT_KEY_FILE"] == "/var/run/secrets/embed-client-cert/client.key"
    assert "secretName: embed-tls" in named.stdout
    assert "secretName: memory-embed-client" in named.stdout


def test_the_hop_adds_no_egress_rule():
    named = render(CHART, *NAMED)
    assert named.returncode == 0, named.stderr
    policies = [o for o in objects(named.stdout) if o["kind"] == "NetworkPolicy"]
    assert len(policies) == 1
    assert policies[0]["spec"]["policyTypes"] == ["Ingress"]
    assert "egress" not in policies[0]["spec"]


def test_an_interval_of_zero_is_refused_by_the_schema():
    refused = render(CHART, *NAMED, "--set", "embedding.intervalSeconds=0")
    assert refused.returncode != 0
    assert "intervalSeconds" in refused.stderr
