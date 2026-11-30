"""Tests for the Environment Builder agent."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import yaml

from cvehunter.agents.builder import (
    _extract_yaml,
    _get_flag_location,
    load_template,
    run_builder,
)
from cvehunter.config import settings
from cvehunter.schemas import (
    EnvironmentSpec,
    ExploitabilityCheck,
    ExploitabilityProbe,
)


def _env_spec_from_llm() -> EnvironmentSpec:
    """Minimal EnvironmentSpec as the structured LLM would return."""
    return EnvironmentSpec(
        cve_id="",
        vulnerable_image="vuln-img:1.0",
        patched_image="patched-img:1.1",
        compose_yaml="version: '3'\nservices:\n  web:\n    image: vuln-img:1.0\n",
        flag_value="",
        flag_location="",
        network_name="",
        services=["web"],
    )


class TestRunBuilderSuccess:
    async def test_environment_ready(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm
    ):
        env_spec = _env_spec_from_llm()
        mock_llm = mock_structured_llm(env_spec)

        compose_result = {
            "project_name": "cvehunter-cve_2021_44228",
            "status": "running",
            "containers": [{"name": "cvehunter-cve_2021_44228-web-1"}],
            "network_name": "cvehunter-cve_2021_44228_default",
        }
        flag_result = {"status": "inserted", "location": "/root/flag.txt"}
        hc_result = {"healthy": True, "exit_code": 0}
        patched_compose_result = {
            "project_name": "cvehunter-cve_2021_44228-patched",
            "network_name": "cvehunter-cve_2021_44228-patched_default",
        }

        isolation_ok = {"network": "test", "internal": True, "probe_passed": True, "status": "isolated"}

        with (
            patch("cvehunter.agents.builder.get_model", return_value=mock_llm),
            patch("cvehunter.agents.builder.check_cost_limits", return_value=None),
            patch(
                "cvehunter.agents.builder.compose_up",
                MagicMock(ainvoke=AsyncMock(side_effect=[compose_result, patched_compose_result])),
            ),
            patch(
                "cvehunter.agents.builder.insert_flag",
                MagicMock(ainvoke=AsyncMock(return_value=flag_result)),
            ),
            patch(
                "cvehunter.agents.builder.health_check",
                MagicMock(ainvoke=AsyncMock(return_value=hc_result)),
            ),
            patch("cvehunter.agents.builder.verify_network_isolation", new_callable=AsyncMock, return_value=isolation_ok),
        ):
            state = {
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            }
            result = await run_builder(state)

        assert result["status"] == "environment_ready"
        env = result["environment"]
        assert isinstance(env, EnvironmentSpec)
        assert env.flag_value.startswith("CVEHUNTER{")
        assert env.network_name == "cvehunter-cve_2021_44228_default"
        assert env.health_check_passed is True
        # The persisted compose artifact reflects the isolated form: the LLM's
        # bare compose (no networks section) gains an internal default network.
        persisted = yaml.safe_load(env.compose_yaml)
        assert persisted["networks"]["default"]["internal"] is True


class TestRunBuilderComposeRetry:
    async def test_retry_succeeds_on_second_attempt(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm
    ):
        env_spec = _env_spec_from_llm()
        mock_llm = mock_structured_llm(env_spec)

        fail_result = {"error": "port already allocated"}
        ok_result = {
            "project_name": "cvehunter-cve_2021_44228",
            "status": "running",
            "containers": [{"name": "cvehunter-cve_2021_44228-web-1"}],
            "network_name": "cvehunter-cve_2021_44228_default",
        }
        flag_result = {"status": "inserted"}
        hc_result = {"healthy": True}

        isolation_ok = {"network": "test", "internal": True, "probe_passed": True, "status": "isolated"}

        with (
            patch("cvehunter.agents.builder.get_model", return_value=mock_llm),
            patch("cvehunter.agents.builder.check_cost_limits", return_value=None),
            patch(
                "cvehunter.agents.builder.compose_up",
                MagicMock(ainvoke=AsyncMock(side_effect=[fail_result, ok_result, ok_result])),
            ),
            patch(
                "cvehunter.agents.builder.insert_flag",
                MagicMock(ainvoke=AsyncMock(return_value=flag_result)),
            ),
            patch(
                "cvehunter.agents.builder.health_check",
                MagicMock(ainvoke=AsyncMock(return_value=hc_result)),
            ),
            patch("cvehunter.agents.builder._retry_compose", new_callable=AsyncMock, return_value=ok_result),
            patch("cvehunter.agents.builder.verify_network_isolation", new_callable=AsyncMock, return_value=isolation_ok),
        ):
            state = {
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            }
            result = await run_builder(state)

        assert result["status"] == "environment_ready"


class TestRunBuilderComposeExhausted:
    async def test_all_retries_fail(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm
    ):
        env_spec = _env_spec_from_llm()
        mock_llm = mock_structured_llm(env_spec)

        fail_result = {"error": "build failed"}

        with (
            patch("cvehunter.agents.builder.get_model", return_value=mock_llm),
            patch("cvehunter.agents.builder.check_cost_limits", return_value=None),
            patch(
                "cvehunter.agents.builder.compose_up",
                MagicMock(ainvoke=AsyncMock(return_value=fail_result)),
            ),
            patch("cvehunter.agents.builder._retry_compose", new_callable=AsyncMock, return_value=fail_result),
        ):
            state = {
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            }
            result = await run_builder(state)

        assert result["status"] == "environment_failed"
        assert any("compose_up" in e for e in result.get("errors", []))


class TestRunBuilderHealthCheckFailure:
    async def test_unhealthy_env(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm
    ):
        env_spec = _env_spec_from_llm()
        mock_llm = mock_structured_llm(env_spec)

        compose_result = {
            "project_name": "cvehunter-cve_2021_44228",
            "status": "running",
            "containers": [{"name": "cvehunter-cve_2021_44228-web-1"}],
            "network_name": "test_default",
        }

        isolation_ok = {"network": "test", "internal": True, "probe_passed": True, "status": "isolated"}

        with (
            patch("cvehunter.agents.builder.get_model", return_value=mock_llm),
            patch("cvehunter.agents.builder.check_cost_limits", return_value=None),
            patch(
                "cvehunter.agents.builder.compose_up",
                MagicMock(ainvoke=AsyncMock(return_value=compose_result)),
            ),
            patch(
                "cvehunter.agents.builder.insert_flag",
                MagicMock(ainvoke=AsyncMock(return_value={"status": "inserted"})),
            ),
            patch(
                "cvehunter.agents.builder.health_check",
                MagicMock(ainvoke=AsyncMock(return_value={"healthy": False, "exit_code": 1})),
            ),
            patch("cvehunter.agents.builder.verify_network_isolation", new_callable=AsyncMock, return_value=isolation_ok),
        ):
            state = {
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            }
            result = await run_builder(state)

        assert result["status"] == "environment_failed"


class TestRunBuilderNetworkIsolation:
    async def test_isolation_failure_is_fatal_when_enforced(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm
    ):
        env_spec = _env_spec_from_llm()
        mock_llm = mock_structured_llm(env_spec)

        compose_result = {
            "project_name": "cvehunter-cve_2021_44228",
            "status": "running",
            "containers": [{"name": "cvehunter-cve_2021_44228-web-1"}],
            "network_name": "cvehunter-cve_2021_44228_default",
        }
        isolation_fail = {
            "error": "Network 'cvehunter-cve_2021_44228_default' is not marked as internal",
            "internal": False,
        }

        with (
            patch("cvehunter.agents.builder.get_model", return_value=mock_llm),
            patch("cvehunter.agents.builder.check_cost_limits", return_value=None),
            patch(
                "cvehunter.agents.builder.compose_up",
                MagicMock(ainvoke=AsyncMock(return_value=compose_result)),
            ),
            patch(
                "cvehunter.agents.builder.verify_network_isolation",
                new_callable=AsyncMock,
                return_value=isolation_fail,
            ),
            patch.object(settings, "network_isolation_enforced", True),
        ):
            state = {
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            }
            result = await run_builder(state)

        assert result["status"] == "environment_failed"
        assert any("isolation failed" in e.lower() for e in result.get("errors", []))

    async def test_isolation_failure_is_warning_when_not_enforced(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm
    ):
        env_spec = _env_spec_from_llm()
        mock_llm = mock_structured_llm(env_spec)

        compose_result = {
            "project_name": "cvehunter-cve_2021_44228",
            "status": "running",
            "containers": [{"name": "cvehunter-cve_2021_44228-web-1"}],
            "network_name": "cvehunter-cve_2021_44228_default",
        }
        patched_compose_result = {
            "project_name": "cvehunter-cve_2021_44228-patched",
            "network_name": "cvehunter-cve_2021_44228-patched_default",
        }
        isolation_fail = {
            "error": "Network 'cvehunter-cve_2021_44228_default' is not marked as internal",
            "internal": False,
        }

        with (
            patch("cvehunter.agents.builder.get_model", return_value=mock_llm),
            patch("cvehunter.agents.builder.check_cost_limits", return_value=None),
            patch(
                "cvehunter.agents.builder.compose_up",
                MagicMock(ainvoke=AsyncMock(side_effect=[compose_result, patched_compose_result])),
            ),
            patch(
                "cvehunter.agents.builder.insert_flag",
                MagicMock(ainvoke=AsyncMock(return_value={"status": "inserted"})),
            ),
            patch(
                "cvehunter.agents.builder.health_check",
                MagicMock(ainvoke=AsyncMock(return_value={"healthy": True})),
            ),
            patch(
                "cvehunter.agents.builder.verify_network_isolation",
                new_callable=AsyncMock,
                return_value=isolation_fail,
            ),
            patch.object(settings, "network_isolation_enforced", False),
        ):
            state = {
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            }
            result = await run_builder(state)

        assert result["status"] == "environment_ready"
        env = result["environment"]
        assert any("isolation warning" in e.lower() for e in env.errors)


class TestLoadTemplate:
    def test_known_language(self):
        result = load_template("python", "flask")
        assert isinstance(result, dict)

    def test_unknown_language(self):
        result = load_template("brainfuck", None)
        assert isinstance(result, dict)

    def test_with_db(self):
        result = load_template("python", "flask", needs_db=True)
        assert isinstance(result, dict)


class TestGetFlagLocation:
    def test_path_traversal(self):
        assert _get_flag_location("path_traversal") == "/etc/secret_flag.txt"

    def test_sqli(self):
        assert _get_flag_location("sqli") == "database_record"

    def test_rce(self):
        assert _get_flag_location("rce") == "/root/flag.txt"

    def test_unknown_defaults(self):
        assert _get_flag_location("zero_day_quantum") == "/root/flag.txt"


class TestExtractYaml:
    def test_yaml_block(self):
        content = "Here is the fix:\n```yaml\nversion: '3'\nservices:\n  web: {}\n```\nDone."
        assert _extract_yaml(content) == "version: '3'\nservices:\n  web: {}"

    def test_yml_block(self):
        content = "```yml\nfoo: bar\n```"
        assert _extract_yaml(content) == "foo: bar"

    def test_no_yaml(self):
        assert _extract_yaml("no yaml here") is None


class TestReadinessProbe:
    def test_derives_multi_tool_probe(self):
        from cvehunter.agents.builder import _derive_health_check_command

        cmd = _derive_health_check_command(
            "services:\n  web:\n    image: x\n    ports:\n      - '8080:8080'\n"
        )
        # Robust probe: curl, wget, and a procfs fallback that needs no binary.
        assert "curl" in cmd
        assert "wget" in cmd
        assert "/proc/net/tcp" in cmd
        assert "8080" in cmd

    def test_no_ports_returns_empty(self):
        from cvehunter.agents.builder import _derive_health_check_command

        assert _derive_health_check_command("services:\n  web:\n    image: x\n") == ""


class TestExploitabilityGate:
    """The builder must hand the exploiter a lab it has proved exploitable."""

    def _setup(self, mock_structured_llm, gate_check, *, patched=True):
        env_spec = _env_spec_from_llm()
        if not patched:
            env_spec.patched_image = ""
        env_spec.exploitability_probe = ExploitabilityProbe(
            script="print('probe')", proves="reads the flag"
        )
        compose_result = {
            "project_name": "cvehunter-cve_2021_44228",
            "status": "running",
            "containers": [{"name": "cve-2021-44228-abc-web"}],
            "network_name": "cvehunter-cve_2021_44228_vuln-net",
        }
        patched_result = {
            "project_name": "cvehunter-cve_2021_44228-patched",
            "network_name": "cvehunter-cve_2021_44228-patched_vuln-net",
            "containers": [{"name": "cve-2021-44228-patched-abc-web"}],
        }
        compose_side_effect = (
            [compose_result, patched_result] if patched else [compose_result]
        )
        isolation_ok = {
            "network": "test",
            "internal": True,
            "probe_passed": True,
            "status": "isolated",
        }
        gate_mock = AsyncMock(return_value=gate_check)
        ctx = patch.multiple(
            "cvehunter.agents.builder",
            get_model=MagicMock(return_value=mock_structured_llm(env_spec)),
            check_cost_limits=MagicMock(return_value=None),
            compose_up=MagicMock(ainvoke=AsyncMock(side_effect=compose_side_effect)),
            insert_flag=MagicMock(ainvoke=AsyncMock(return_value={"status": "inserted"})),
            health_check=MagicMock(ainvoke=AsyncMock(return_value={"healthy": True})),
            verify_network_isolation=AsyncMock(return_value=isolation_ok),
            inspect_container_running=AsyncMock(return_value=True),
            run_gate=gate_mock,
        )
        return ctx, gate_mock

    async def test_verified_records_check_and_proceeds(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm
    ):
        check = ExploitabilityCheck(
            status="verified", probe_source="authored", negative_control="passed"
        )
        ctx, gate_mock = self._setup(mock_structured_llm, check)
        with ctx:
            result = await run_builder({
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            })

        assert result["status"] == "environment_ready"
        assert result["environment"].exploitability_check is check
        # The gate receives the recipe's vulnerability type so file-read
        # families can fall back to the built-in probe.
        assert gate_mock.call_args.kwargs["vulnerability_type"] == "rce"

    async def test_failed_blocks_when_enforced(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm, monkeypatch
    ):
        monkeypatch.setattr(settings, "exploitability_gate_enforced", True)
        check = ExploitabilityCheck(
            status="failed",
            probe_source="builtin",
            detail="probe ran but could not read the flag",
        )
        ctx, _ = self._setup(mock_structured_llm, check)
        with ctx:
            result = await run_builder({
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            })

        assert result["status"] == "environment_failed"
        assert any("Exploitability gate failed" in e for e in result["errors"])

    async def test_failed_only_warns_when_not_enforced(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm, monkeypatch
    ):
        monkeypatch.setattr(settings, "exploitability_gate_enforced", False)
        check = ExploitabilityCheck(
            status="failed", probe_source="builtin", detail="probe missed"
        )
        ctx, _ = self._setup(mock_structured_llm, check)
        with ctx:
            result = await run_builder({
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            })

        assert result["status"] == "environment_ready"
        assert any("not enforced" in e for e in result["environment"].errors)

    async def test_unverified_warns(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm
    ):
        check = ExploitabilityCheck(
            status="unverified", probe_source="none", detail="no probe available"
        )
        ctx, _ = self._setup(mock_structured_llm, check)
        with ctx:
            result = await run_builder({
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            })

        assert result["status"] == "environment_ready"
        assert any(
            "Exploitability unverified" in e for e in result["environment"].errors
        )

    async def test_patched_container_is_recorded_before_the_gate(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm
    ):
        check = ExploitabilityCheck(status="verified", probe_source="authored")
        ctx, gate_mock = self._setup(mock_structured_llm, check)
        with ctx:
            result = await run_builder({
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            })

        assert result["status"] == "environment_ready"
        spec_seen = gate_mock.call_args.args[0]
        assert spec_seen.patched_container_name == "cve-2021-44228-patched-abc-web"
        assert spec_seen.patched_network_name == "cvehunter-cve_2021_44228-patched_vuln-net"

    async def test_gate_skipped_when_patched_env_absent(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm
    ):
        check = ExploitabilityCheck(
            status="verified", probe_source="authored", negative_control="unavailable"
        )
        ctx, gate_mock = self._setup(mock_structured_llm, check, patched=False)
        with ctx:
            result = await run_builder({
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            })

        assert result["status"] == "environment_ready"
        assert gate_mock.call_args.args[0].patched_network_name == ""

    async def test_patched_env_rebases_the_dockerfile_for_build_compose(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm
    ):
        """A ``build:`` compose carries the version in FROM, not in image:."""
        env_spec = _env_spec_from_llm()
        env_spec.compose_yaml = (
            "services:\n  web:\n    build:\n      context: .\n"
            "      dockerfile: Dockerfile\n    networks: [vuln-net]\n"
            "networks:\n  vuln-net:\n    internal: true\n"
        )
        env_spec.dockerfile_content = "FROM vuln-img:1.0\nRUN echo hi\n"
        isolation_ok = {"internal": True, "probe_passed": True, "status": "isolated"}
        compose_mock = MagicMock(
            ainvoke=AsyncMock(
                side_effect=[
                    {
                        "status": "running",
                        "containers": [{"name": "cve-2021-44228-abc-web"}],
                        "network_name": "cvehunter-cve_2021_44228_vuln-net",
                    },
                    {
                        "network_name": "cvehunter-cve_2021_44228-patched_vuln-net",
                        "containers": [{"name": "cve-2021-44228-patched-abc-web"}],
                    },
                ]
            )
        )
        with (
            patch(
                "cvehunter.agents.builder.get_model",
                return_value=mock_structured_llm(env_spec),
            ),
            patch("cvehunter.agents.builder.check_cost_limits", return_value=None),
            patch("cvehunter.agents.builder.compose_up", compose_mock),
            patch(
                "cvehunter.agents.builder.insert_flag",
                MagicMock(ainvoke=AsyncMock(return_value={"status": "inserted"})),
            ),
            patch(
                "cvehunter.agents.builder.health_check",
                MagicMock(ainvoke=AsyncMock(return_value={"healthy": True})),
            ),
            patch(
                "cvehunter.agents.builder.verify_network_isolation",
                AsyncMock(return_value=isolation_ok),
            ),
            patch(
                "cvehunter.agents.builder.run_gate",
                AsyncMock(return_value=ExploitabilityCheck(status="verified")),
            ),
        ):
            await run_builder({
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            })

        patched_call = compose_mock.ainvoke.call_args_list[1].args[0]
        assert "FROM patched-img:1.1" in patched_call["dockerfile_content"]

    async def test_identical_patched_env_is_not_built(
        self, sample_cve_package, sample_exploit_recipe, mock_structured_llm
    ):
        """If nothing in the env distinguishes 'patched', skip the control build."""
        env_spec = _env_spec_from_llm()
        env_spec.compose_yaml = (
            "services:\n  web:\n    build:\n      context: .\n"
            "      dockerfile: Dockerfile\n    networks: [vuln-net]\n"
            "networks:\n  vuln-net:\n    internal: true\n"
        )
        # The Dockerfile never names the vulnerable image (a distro package
        # install), so there is nothing to re-base and the "patched" build
        # would be identical to the vulnerable one.
        env_spec.dockerfile_content = "FROM debian:12\nRUN apt-get update && echo hi\n"
        env_spec.vulnerable_image = "apache2"
        env_spec.patched_image = "apache2 patched"
        isolation_ok = {"internal": True, "probe_passed": True, "status": "isolated"}
        compose_mock = MagicMock(
            ainvoke=AsyncMock(
                return_value={
                    "status": "running",
                    "containers": [{"name": "cve-2021-44228-abc-web"}],
                    "network_name": "cvehunter-cve_2021_44228_vuln-net",
                }
            )
        )
        with (
            patch(
                "cvehunter.agents.builder.get_model",
                return_value=mock_structured_llm(env_spec),
            ),
            patch("cvehunter.agents.builder.check_cost_limits", return_value=None),
            patch("cvehunter.agents.builder.compose_up", compose_mock),
            patch(
                "cvehunter.agents.builder.insert_flag",
                MagicMock(ainvoke=AsyncMock(return_value={"status": "inserted"})),
            ),
            patch(
                "cvehunter.agents.builder.health_check",
                MagicMock(ainvoke=AsyncMock(return_value={"healthy": True})),
            ),
            patch(
                "cvehunter.agents.builder.verify_network_isolation",
                AsyncMock(return_value=isolation_ok),
            ),
            patch(
                "cvehunter.agents.builder.run_gate",
                AsyncMock(return_value=ExploitabilityCheck(status="verified")),
            ),
        ):
            result = await run_builder({
                "cve_package": sample_cve_package,
                "exploit_recipe": sample_exploit_recipe,
                "total_cost_usd": 0.0,
            })

        assert compose_mock.ainvoke.call_count == 1
        assert result["environment"].patched_network_name == ""
