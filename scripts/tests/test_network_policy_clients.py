"""THE CALLERS `memory`'s ingress policy admits by default, and NO egress.

The gateway is `memory`'s client for MemoryService (plans/the-memory-module.md,
M5: "ingress only: `networkPolicy.clients` admits the gateway"), and `write`
for WriteSinkService (queue QU7: "`networkPolicy.clients` holds `write` in
addition to every client it holds at the base"), and `recall` for its memory
provider hop (plans/the-recall-module.md, P5: "the `memory` chart admits
`recall` pods on 50052"). Module egress policies are
declined, so the rendered policy carries no egress rule; `memory-db` and `tag`
admit `memory` in their own `networkPolicy.clients` (P8).
"""

from __future__ import annotations

import yaml

from test_render_checks import CHART, objects, render

EXPECTED_CLIENTS = ["gateway", "write", "recall"]


def test_values_yaml_lists_the_gateway_write_and_recall():
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    assert values["networkPolicy"]["clients"] == EXPECTED_CLIENTS
    assert values["networkPolicy"]["enabled"] is True


def test_the_rendered_policy_admits_exactly_the_gateway_write_and_recall_on_50052_and_has_no_egress():
    # NO `--set`: the policy renders at the chart's defaults (yaadgaar 1181).
    result = render(CHART)
    assert result.returncode == 0, result.stderr
    policies = [o for o in objects(result.stdout) if o["kind"] == "NetworkPolicy"]
    assert len(policies) == 1
    spec = policies[0]["spec"]
    assert spec["policyTypes"] == ["Ingress"]
    assert "egress" not in spec
    grpc = [
        rule
        for rule in spec["ingress"]
        if rule["ports"] == [{"protocol": "TCP", "port": 50052}]
    ]
    assert len(grpc) == 1
    admitted = [peer["podSelector"]["matchLabels"]["app"] for peer in grpc[0]["from"]]
    assert admitted == EXPECTED_CLIENTS


def test_the_policy_can_still_be_turned_off():
    result = render(CHART, "--set", "networkPolicy.enabled=false")
    assert result.returncode == 0, result.stderr
    assert not [o for o in objects(result.stdout) if o["kind"] == "NetworkPolicy"]
