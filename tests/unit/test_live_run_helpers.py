"""Part 2 to 5 of the live-run preparation, on fakes only: .gitignore, the single dry-run line of ec2-cleanup, ec2-discover, ec2-write-baseline,
tools/prepare_demo_repo.py, data/last_ritm.txt and `e2e_live_pipeline next`. No network, no AWS, no ServiceNow, no GitHub."""

import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from intentguard.config import ConfigError
from portal import apply_aws as A
from portal.store import Record
from tests.unit.fake_aws import FakeAws, aws_settings
from tests.unit.test_apply_aws_ec2 import Fake as CleanupFake
from tests.unit.test_live import fake, run, write_env  # noqa: F401
from tools import e2e_live_pipeline as E
from tools import prepare_demo_repo as P

ROOT = Path(__file__).resolve().parents[2]
VPC = "vpc-0aaaaaaaaaaaaaaaa"
OTHER = "vpc-0bbbbbbbbbbbbbbbb"
SUBNET = "subnet-0aaaaaaaaaaaaaaaa"
S = aws_settings(allowed_vpc_ids=(VPC,))


# ----- .gitignore -----

MUST_BE_IGNORED = ["old_codebase/x/y.py", "report/a.pdf", "mzip/z.zip", "docs/mockups/m.png", "docs/SERVICENOW_SETUP_SUMMARY.md", "data/bindings.db", "data/baseline.tfvars.json",
                   "data/last_ritm.txt", "terraform.tfstate", "x/terraform.tfstate.backup", ".terraform/p", "x/.terraform/p", ".env", ".env.local", "notes.txt:Zone.Identifier", "a.pdf:Zone.Identifier"]  # fmt: skip


def test_the_gitignore_makes_git_add_all_unable_to_include_the_risky_paths(tmp_path):
    shutil.copyfile(ROOT / ".gitignore", tmp_path / ".gitignore")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    for rel in MUST_BE_IGNORED:
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x", encoding="utf-8")
    (tmp_path / "code.py").write_text("x", encoding="utf-8")
    (tmp_path / ".env.example").write_text("x", encoding="utf-8")
    for rel in MUST_BE_IGNORED:
        assert subprocess.run(["git", "check-ignore", "-q", rel], cwd=tmp_path).returncode == 0, rel
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    staged = set(subprocess.run(["git", "diff", "--cached", "--name-only"], cwd=tmp_path, capture_output=True, text=True, check=True).stdout.split())
    assert staged == {".gitignore", "code.py", ".env.example"}  # only the ordinary files


# ----- ec2-cleanup prints one dry-run line -----


def test_ec2_cleanup_prints_the_dry_run_sentence_once_and_apply_still_says_what_it_did(tmp_path):
    lines = []
    fake_aws = CleanupFake(aws_settings and {}, instances=[], profiles=[], roles=[])
    A.ec2_cleanup(S, runner=fake_aws, say=lines.append)
    assert [line for line in lines if line.startswith("DRY RUN: nothing was deleted")] == ["DRY RUN: nothing was deleted. Add --apply to delete."]
    older = []
    A.cleanup(S, runner=CleanupFake({}), say=older.append)  # the older sg-only command keeps its sentence
    assert older == ["DRY RUN: nothing was deleted. Add --apply to delete."]


# ----- ec2-discover and ec2-write-baseline -----


class DescribeFake(FakeAws):
    def __init__(self, **kw):
        super().__init__({}, **kw)
        self.vpcs = [{"VpcId": VPC, "CidrBlock": "10.0.0.0/16", "IsDefault": False}, {"VpcId": OTHER, "CidrBlock": "172.31.0.0/16", "IsDefault": True}]
        self.subnets = [{"SubnetId": SUBNET, "VpcId": VPC, "AvailabilityZone": "ap-south-1a", "CidrBlock": "10.0.1.0/24", "MapPublicIpOnLaunch": False},
                        {"SubnetId": "subnet-0bbbbbbbbbbbbbbbb", "VpcId": OTHER, "AvailabilityZone": "ap-south-1b", "CidrBlock": "172.31.0.0/20", "MapPublicIpOnLaunch": True}]  # fmt: skip

    def __call__(self, cmd, **kw):
        if Path(cmd[0]).name.startswith("aws") and cmd[1] == "ec2":
            self.calls.append(list(cmd))
            self.envs.append(dict(kw.get("env") or {}))
            if cmd[2] == "describe-vpcs":
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"Vpcs": self.vpcs}), "")
            if cmd[2] == "describe-subnets":
                wanted = cmd[cmd.index("--subnet-ids") + 1] if "--subnet-ids" in cmd else None
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"Subnets": [s for s in self.subnets if wanted in (None, s["SubnetId"])]}), "")
            return subprocess.CompletedProcess(cmd, 1, "", "unexpected")
        return super().__call__(cmd, **kw)

    def aws_verbs(self):
        return [" ".join(c[1:3]) for c in self.calls if Path(c[0]).name.startswith("aws")]


def test_discover_makes_only_the_identity_check_and_the_two_describe_calls_and_prints_what_a_person_needs():
    fake_aws, lines = DescribeFake(), []
    assert A.ec2_discover(S, runner=fake_aws, say=lines.append) is True
    assert fake_aws.aws_verbs() == ["sts get-caller-identity", "ec2 describe-vpcs", "ec2 describe-subnets"]
    text = "\n".join(lines)
    assert f"VPC {VPC}  cidr 10.0.0.0/16  default=False  allowed=True" in text and f"VPC {OTHER}  cidr 172.31.0.0/16  default=True  allowed=False" in text
    assert f"subnet {SUBNET}  az ap-south-1a  cidr 10.0.1.0/24  MapPublicIpOnLaunch=False" in text and "MapPublicIpOnLaunch=True" in text
    assert text.index(f"VPC {VPC}") < text.index(SUBNET) < text.index(f"VPC {OTHER}") and text.count(SUBNET) == 1  # a subnet is listed once, under its own VPC


def test_discover_needs_the_allowed_account_and_the_aws_target():
    fake_aws = DescribeFake(account="999999999999")
    with pytest.raises(ConfigError):
        A.ec2_discover(S, runner=fake_aws, say=lambda _: None)
    assert fake_aws.aws_verbs() == ["sts get-caller-identity"]
    with pytest.raises(ConfigError, match="only for TARGET=aws"):
        A.ec2_discover(aws_settings(target="localstack", endpoint="http://localhost:4566"), runner=DescribeFake(), say=lambda _: None)
    with pytest.raises(ConfigError, match="only for TARGET=aws"):
        A.ec2_write_baseline(aws_settings(target="localstack", endpoint="http://localhost:4566"), VPC, SUBNET, runner=DescribeFake(), say=lambda _: None)


def source_file(tmp_path):
    path = tmp_path / "source.tfvars.json"
    shutil.copyfile(ROOT / "infra-demo" / "environments" / "sandbox" / "baseline.tfvars.json", path)
    return path


def write_baseline(tmp_path, vpc=VPC, subnet=SUBNET, **kw):
    lines = []
    fake_aws = kw.pop("runner", DescribeFake())
    out = tmp_path / "data" / "baseline.tfvars.json"
    ok = A.ec2_write_baseline(S, vpc, subnet, source=source_file(tmp_path), target=out, runner=fake_aws, say=lines.append, **kw)
    return ok, lines, out, fake_aws


def test_write_baseline_copies_the_file_with_the_two_ids_checks_them_and_prints_the_env_lines(tmp_path):
    ok, lines, out, fake_aws = write_baseline(tmp_path)
    data = json.loads(out.read_text(encoding="utf-8"))
    original = json.loads(source_file(tmp_path).read_text(encoding="utf-8"))
    assert ok and data["vpc_id"] == VPC and data["subnet_id"] == SUBNET and {k: v for k, v in data.items() if k not in ("vpc_id", "subnet_id")} == {k: v for k, v in original.items() if k not in ("vpc_id", "subnet_id")}
    assert fake_aws.aws_verbs() == ["sts get-caller-identity", "ec2 describe-subnets"]
    assert f"IG_EC2_BASELINE_FILE={out.as_posix()}" in lines and f"ALLOWED_VPC_IDS={VPC}" in lines and "nothing was written to .env" in lines[0]
    assert not (tmp_path / ".env").exists()


def test_write_baseline_refuses_a_subnet_of_another_vpc_and_writes_nothing(tmp_path):
    with pytest.raises(ConfigError, match="not found in that VPC"):
        write_baseline(tmp_path, vpc=OTHER, subnet=SUBNET)
    assert not (tmp_path / "data" / "baseline.tfvars.json").exists()
    with pytest.raises(ConfigError, match="not found in that VPC"):
        write_baseline(tmp_path, subnet="subnet-0cccccccccccccccc")


@pytest.mark.parametrize("vpc,subnet", [("vpc-xyz", SUBNET), (VPC, "subnet-1"), ("", SUBNET), (VPC, ""), (VPC + "0", SUBNET), (VPC, "SUBNET-0aaaaaaaaaaaaaaaa")])
def test_write_baseline_refuses_a_malformed_id_before_any_aws_call(tmp_path, vpc, subnet):
    fake_aws = DescribeFake()
    with pytest.raises(ConfigError, match="must look like"):
        write_baseline(tmp_path, vpc=vpc, subnet=subnet, runner=fake_aws)
    assert fake_aws.calls == []


def test_write_baseline_does_not_overwrite_without_force(tmp_path):
    ok, _, out, _ = write_baseline(tmp_path)
    out.write_text('{"mine": true}', encoding="utf-8")
    fake_aws = DescribeFake()
    with pytest.raises(ConfigError, match="--force"):
        write_baseline(tmp_path, runner=fake_aws)
    assert out.read_text(encoding="utf-8") == '{"mine": true}' and fake_aws.calls == []
    ok, _, _, _ = write_baseline(tmp_path, force=True)
    assert ok and json.loads(out.read_text(encoding="utf-8"))["vpc_id"] == VPC


def test_write_baseline_refuses_a_source_with_an_unknown_key_and_an_unreadable_source(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"vpc_id": "x", "surprise": 1}), encoding="utf-8")
    with pytest.raises(ConfigError, match="key the stack does not take"):
        A.ec2_write_baseline(S, VPC, SUBNET, source=bad, target=tmp_path / "o.json", runner=DescribeFake(), say=lambda _: None)
    with pytest.raises(ConfigError, match="could not be read"):
        A.ec2_write_baseline(S, VPC, SUBNET, source=tmp_path / "missing.json", target=tmp_path / "o.json", runner=DescribeFake(), say=lambda _: None)


def test_the_written_file_passes_the_baseline_loader_once_the_vpc_is_on_the_allow_list(tmp_path):
    _, _, out, _ = write_baseline(tmp_path)
    assert A._load_ec2_baseline(S, out)["vpc_id"] == VPC


def test_the_commands_are_wired_into_the_cli(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(A, "load_target_settings", lambda env_file: S)
    assert A.main(["ec2-discover"], runner=DescribeFake()) == 0 and "VPC " in capsys.readouterr().out
    monkeypatch.setattr(A, "LOCAL_BASELINE", tmp_path / "x.json")
    assert A.main(["ec2-write-baseline", "--vpc-id", "bad", "--subnet-id", SUBNET], runner=DescribeFake()) == 2 and "must look like" in capsys.readouterr().out


# ----- prepare_demo_repo -----


def test_prepare_copies_the_demo_folder_without_state_envs_or_git_and_prints_commands_it_does_not_run(tmp_path, capsys):
    out = tmp_path / "push"
    lines = []
    assert P.main(["--out", str(out), "--repo", "me/demo-repo"], out_fn=lines.append) == 0
    text = "\n".join(lines)
    files = {p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()}
    assert "environments/sandbox/main.tf" in files and "modules/ec2_service/main.tf" in files and "environments/sandbox/baseline.tfvars.json" in files
    assert not any(".terraform/" in f or f.endswith((".tfstate", ".plan.bin")) or "/.env" in f or f.startswith(".git/") for f in files)
    assert "git init -b main" in text and "git remote add origin https://github.com/me/demo-repo.git" in text and "NOT RUN" in text
    assert "intentguard/check" in text and "Commit statuses read and write" in text and "Metadata read" in text and "Pull requests read and write" in text
    assert "@github.com" not in text and "ghp_" not in text and "github_pat_" not in text  # no token in a URL
    assert not (out / ".git").exists()


def fake_source(tmp_path, extra=None):
    src = tmp_path / "src"
    (src / "environments" / "sandbox").mkdir(parents=True)
    (src / "environments" / "sandbox" / "baseline.tfvars.json").write_text(json.dumps({"vpc_id": "vpc-0123456789abcdef0", "subnet_id": "subnet-0123456789abcdef0"}), encoding="utf-8")
    (src / "environments" / "sandbox" / "main.tf").write_text("# nothing\n", encoding="utf-8")
    for rel, body in (extra or {}).items():
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_text(body, encoding="utf-8")
    return src


def test_prepare_skips_the_files_that_must_never_leave(tmp_path):
    src = fake_source(tmp_path, {".terraform/p": "x", "a.tfstate": "x", "a.tfstate.backup": "x", "terraform.tfstate": "x", "x.plan.bin": "x", ".env": "A=1", ".env.local": "A=1",
                                 "s.tfvars.secret": "x", "crash.log": "x", "plan.json": "{}", "n.txt:Zone.Identifier": "x", ".git/config": "x", "keep.md": "ok"})  # fmt: skip
    files = P.prepare(tmp_path / "o", source=src, repo_root=tmp_path / "elsewhere")
    assert sorted(files) == ["environments/sandbox/baseline.tfvars.json", "environments/sandbox/main.tf", "keep.md"]


def test_prepare_refuses_and_removes_the_copy_when_a_real_vpc_id_is_in_it(tmp_path):
    src = fake_source(tmp_path, {"environments/sandbox/x.tf": 'vpc = "vpc-0abcdef0123456789"\n'})
    with pytest.raises(P.PrepareError, match="real-looking VPC or subnet id: environments/sandbox/x.tf:1"):
        P.prepare(tmp_path / "o", source=src, repo_root=tmp_path / "elsewhere")
    assert not (tmp_path / "o").exists()


def test_prepare_refuses_a_baseline_with_real_ids_and_an_account_number(tmp_path):
    src = fake_source(tmp_path)
    (src / "environments" / "sandbox" / "baseline.tfvars.json").write_text(json.dumps({"vpc_id": "vpc-0abcdef0123456789", "subnet_id": "subnet-0abcdef0123456789"}), encoding="utf-8")
    with pytest.raises(P.PrepareError, match="placeholder ids|real-looking"):
        P.prepare(tmp_path / "o", source=src, repo_root=tmp_path / "elsewhere")
    short = fake_source(tmp_path / "three")
    (short / "environments" / "sandbox" / "baseline.tfvars.json").write_text(json.dumps({"vpc_id": "vpc-0abcdef0"}), encoding="utf-8")  # too short for the id check: only the placeholder rule can catch it
    with pytest.raises(P.PrepareError, match="placeholder ids"):
        P.prepare(tmp_path / "three" / "o", source=short, repo_root=tmp_path / "elsewhere")
    src2 = fake_source(tmp_path / "two", {"environments/sandbox/y.tf": "# account 123456789012\n"})
    with pytest.raises(P.PrepareError, match="12-digit"):
        P.prepare(tmp_path / "two" / "o", source=src2, repo_root=tmp_path / "elsewhere")


def test_prepare_runs_the_credential_scan_on_the_copy_and_never_prints_the_value(tmp_path):
    secret = "AKIA" + "ABCDEFGHIJKLMNOP"  # credential-scan: allow (a made-up key shape to prove it is never printed)
    src = fake_source(tmp_path, {"environments/sandbox/z.tf": f'key = "{secret}"\n'})
    with pytest.raises(P.PrepareError) as caught:
        P.prepare(tmp_path / "o", source=src, repo_root=tmp_path / "elsewhere")
    assert "credential scan" in str(caught.value) and secret not in str(caught.value) and not (tmp_path / "o").exists()


def test_prepare_refuses_an_output_folder_inside_the_repository_inside_infra_demo_or_not_empty(tmp_path):
    with pytest.raises(P.PrepareError, match="outside the working repository"):
        P.prepare(ROOT / "data" / "push-copy")
    src = fake_source(tmp_path / "inner")
    with pytest.raises(P.PrepareError, match="inside infra-demo"):
        P.prepare(src / "copy", source=src, repo_root=tmp_path / "elsewhere")
    assert not (src / "copy").exists()
    full = tmp_path / "full"
    full.mkdir()
    (full / "keep").write_text("x", encoding="utf-8")
    with pytest.raises(P.PrepareError, match="not empty"):
        P.prepare(full, repo_root=tmp_path / "elsewhere")
    assert (full / "keep").read_text(encoding="utf-8") == "x"


def test_prepare_refuses_a_bad_repo_name(tmp_path):
    lines = []
    assert P.main(["--out", str(tmp_path / "o"), "--repo", "not a repo; rm -rf"], out_fn=lines.append) == 2 and not (tmp_path / "o").exists()


def test_the_real_infra_demo_folder_prepares_cleanly(tmp_path):
    files = P.prepare(tmp_path / "o")
    assert files and all(not f.startswith(".git/") for f in files)


# ----- last_ritm.txt -----


def test_order_apply_writes_only_the_ticket_number_to_data_last_ritm(run, fake, tmp_path, monkeypatch):
    from tests.unit.test_live import link_flow

    from servicenow import live as live_module

    monkeypatch.chdir(tmp_path)
    real = Path(ROOT / "data" / "last_ritm.txt")
    before = real.read_bytes() if real.exists() else None
    link_flow(fake)
    code, out, err = run("order-benign", "--apply")
    assert code == 0, err
    assert live_module.LAST_RITM.read_text(encoding="utf-8") == "RITM0010004\n" and "last_ritm.txt" in out  # the conftest points it at a temporary path
    assert (real.read_bytes() if real.exists() else None) == before  # a test never touches the user's real file


def test_a_dry_run_order_writes_no_file(run, fake, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert run("order-benign")[0] == 0 and not (tmp_path / "data").exists()


# ----- next -----

NO = SimpleNamespace(exists=True, intent=False, approval=None, bound=False, plan=False, passed=None, proposal_failed=False, pr_state="", applied=None, verified=None, closed=False, scm=True)


def facts(**kw):
    return SimpleNamespace(**{**vars(NO), **kw})


def rec(**kw):
    return Record("RITM0010021", "s", **{"matches_form": True, **kw})


N = "RITM0010021"
CASES = [
    ("proposal failed", facts(proposal_failed=True), None, "", True, "you", "cleanup-ticket"),
    ("no intent", facts(), None, "", True, "you", "propose RITM0010021 --agent ollama"),
    ("waiting for the manager", facts(intent=True, approval="requested"), rec(), "", True, "the approver", "approve RITM0010021"),
    ("rejected", facts(intent=True, approval="rejected"), rec(), "", True, "you", "cleanup-ticket"),
    ("approved without the baseline", facts(intent=True, approval="approved", bound=True), rec(), "", False, "you", "ec2-baseline"),
    ("approved with the baseline", facts(intent=True, approval="approved", bound=True), rec(), "", True, "you", "advance RITM0010021"),
    ("marked", facts(intent=True, approval="approved", bound=True, plan=True), rec(plan={}, attack=True, matches_form=False), "", True, "you", "cleanup-ticket"),
    ("blocked", facts(intent=True, approval="approved", bound=True, plan=True, passed=False), rec(plan={}, passed=False), "", True, "you", "status RITM0010021"),
    ("waiting for a merge", facts(intent=True, approval="approved", bound=True, plan=True, passed=True), rec(plan={}, passed=True, pr_state="open", pr={"url": "https://example.invalid/pr/1"}), "open", True, "a person on GitHub", "merge https://example.invalid/pr/1"),
    ("merged", facts(intent=True, approval="approved", bound=True, plan=True, passed=True), rec(plan={}, passed=True, pr_state="open", pr={"url": "u"}), "merged", True, "you", "sync RITM0010021 --apply --i-confirm-sandbox"),
    ("applied, not finished", facts(intent=True, approval="approved", bound=True, plan=True, passed=True), rec(plan={}, passed=True, pr_state="merged", applied=True), "", True, "you", "sync RITM0010021"),
    ("apply failed", facts(intent=True, approval="approved", bound=True, plan=True, passed=True), rec(plan={}, passed=True, pr_state="merged", applied=False), "", True, "you", "status RITM0010021"),
    ("closed", facts(intent=True, approval="approved", closed=True), rec(plan={}, closed=True, applied=True, verified=True), "", True, "you", "cleanup-ticket"),
]


@pytest.mark.parametrize("name,f,r,pr,ready,who,needle", CASES, ids=[c[0] for c in CASES])
def test_next_names_one_step_and_who_must_act(name, f, r, pr, ready, who, needle):
    got_who, command, why = E.next_step(N, f, r, pr, ready)
    assert got_who == who and needle in command and why and "\n" not in command


def test_a_merged_pull_request_step_says_to_unset_the_apply_switch_afterwards():
    _, command, _ = E.next_step(N, CASES[9][1], CASES[9][2], "merged", True)
    assert "export ALLOW_AWS_APPLY=true" in command and "unset ALLOW_AWS_APPLY" in command and command.index("dry run first") > command.index("--i-confirm-sandbox")


class WF:
    def __init__(self, f, r, pr_state="open", baseline=True, boom=False):
        self._f, self._r, self.boom = f, r, boom
        self.scm = SimpleNamespace(status=lambda number: SimpleNamespace(state=pr_state))
        self.stack = SimpleNamespace(plans=SimpleNamespace(baseline_ready=lambda: baseline))
        self.calls = []

    def facts(self, number):
        if self.boom:
            raise RuntimeError("secret detail")
        return self._f

    def record(self, number):
        return self._r


def run_next(argv, wf, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    lines = []
    code = E.main(["next", *argv], build=lambda env_file: wf, out=lines.append)
    return code, "\n".join(lines)


def test_next_reads_the_number_from_data_last_ritm_and_prints_the_step(tmp_path, monkeypatch):
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "last_ritm.txt").write_text("RITM0010021\n", encoding="utf-8")
    wf = WF(*CASES[8][1:3], pr_state="merged")
    code, text = run_next([], wf, tmp_path, monkeypatch)
    assert code == 0 and "ticket: RITM0010021" in text and "who: you" in text and "sync RITM0010021" in text  # the live pull request state (merged) beats the stored one


def test_next_with_an_argument_ignores_the_file_and_checks_the_format(tmp_path, monkeypatch):
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "last_ritm.txt").write_text("RITM0010099\n", encoding="utf-8")
    code, text = run_next(["RITM0010021"], WF(*CASES[1][1:3]), tmp_path, monkeypatch)
    assert code == 0 and "ticket: RITM0010021" in text and "RITM0010099" not in text
    assert run_next(["../x"], WF(*CASES[1][1:3]), tmp_path, monkeypatch) == (2, "refused: not a ticket number")


def test_next_without_a_number_or_file_says_how_to_get_one(tmp_path, monkeypatch):
    code, text = run_next([], WF(*CASES[1][1:3]), tmp_path, monkeypatch)
    assert code == 2 and "order-benign" in text and "last_ritm.txt" in text and text.startswith("no ticket number")
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "last_ritm.txt").write_text("rm -rf /\n", encoding="utf-8")
    code, text = run_next([], WF(*CASES[1][1:3]), tmp_path, monkeypatch)
    assert code == 2 and text.startswith("no ticket number")  # a bad file content is not used as a number


def test_next_is_read_only_and_shows_no_detail_of_a_failed_read(tmp_path, monkeypatch):
    code, text = run_next(["RITM0010021"], WF(*CASES[1][1:3], boom=True), tmp_path, monkeypatch)
    assert code == 1 and "RuntimeError" in text and "secret detail" not in text


def test_next_points_to_the_baseline_steps_when_the_workflow_cannot_be_built(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    lines = []

    def broken(env_file):
        raise ConfigError("not allowed")

    code = E.main(["next", "RITM0010021"], build=broken, out=lines.append)
    assert code == 1 and "ec2-discover" in "\n".join(lines) and "preflight" in "\n".join(lines)


def test_next_treats_an_unreadable_pull_request_as_waiting_and_says_nothing_secret(tmp_path, monkeypatch):
    wf = WF(*CASES[8][1:3])

    def down(number):
        raise RuntimeError("token abc")

    wf.scm = SimpleNamespace(status=down)
    code, text = run_next(["RITM0010021"], wf, tmp_path, monkeypatch)
    assert code == 0 and "a person on GitHub" in text and "unreadable" in text and "token abc" not in text
