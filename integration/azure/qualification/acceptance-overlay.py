"""Reproduce legacy acceptance binaries from sources predating the AKS build tag."""
import argparse
import json
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("sources", type=Path, help="directory containing the Azure CAA and Kata worktrees")
parser.add_argument("output", type=Path)
parser.add_argument("fixtures", type=Path)
args = parser.parse_args()
out = args.output.resolve()
src = args.sources.resolve()
kata = src / "kata-launch-dev/src/runtime/virtcontainers"
caa = src / "cloud-api-adaptor/src/cloud-api-adaptor/pkg/adaptor/cloud"
azure = src / "cloud-api-adaptor/src/cloud-providers/azure"
if any(path.exists() for path in (kata / "azure_aks.go", caa / "azure_aks.go", azure / "snp_aks.go")):
    parser.error("Use qualification/build-azure-node.sh with tagged AKS sources")
out.mkdir(parents=True, exist_ok=True)
files = {}

def amend(source, edits):
    content = source.read_text()
    for old, new in edits:
        if content.count(old) != 1:
            raise ValueError(f"unexpected source at {source}: {old}")
        content = content.replace(old, new)
    dest = out / source.name
    dest.write_text(content)
    files[str(source)] = str(dest)

amend(kata/"hypervisor.go", [("SandboxName string", "SandboxName string\n\tAcceptancePodUID string")])
amend(kata/"sandbox.go", [("// These values are required by remote hypervisor",
    "sandboxConfig.HypervisorConfig.AcceptancePodUID = sandboxConfig.Containers[0].Annotations[cri.SandboxUID]\n\t\t// These values are required by remote hypervisor")])
amend(kata/"remote.go", [("annotations := map[string]string{}", "annotations := map[string]string{cri.SandboxUID: hypervisorConfig.AcceptancePodUID}")])
amend(caa/"types.go", [("type cloudService struct {", "type cloudService struct {\n\tclaimSlot func(context.Context, string, string, string, string) error"),("type sandbox struct {", "type sandbox struct {\n\tacceptanceUID string")])
amend(caa/"cloud.go", [("provider:     provider,", "provider:     provider,\n\t\tclaimSlot: claimAcceptanceSlot,"),("sandbox := &sandbox{", "sandbox := &sandbox{\n\t\tacceptanceUID: req.Annotations[annotations.SandboxUID],"),
    ("recovery, durable := s.provider.(azureRecovery)",
     """if sandbox.azurePodUID != "" && sandbox.acceptanceUID != sandbox.azurePodUID {
        s.completeInstanceLifecycle(lease)
        return nil, fmt.Errorf("acceptance Pod UID differs from the current Azure SNP owner")
    }
    if preflight, ok := s.provider.(interface{ ProbeAcceptanceReadback() error }); ok {
        if err := preflight.ProbeAcceptanceReadback(); err != nil {
            if lease != nil && sandbox.azurePodUID != "" {
                s.completeInstanceLifecycle(lease)
            }
            return nil, fmt.Errorf("acceptance readback before allocation: %w", err)
        }
    }
    if err := s.claimSlot(ctx, sandbox.podNamespace, sandbox.podName, sandbox.acceptanceUID, string(sid)); err != nil {
        if lease != nil && sandbox.azurePodUID != "" {
            s.completeInstanceLifecycle(lease)
        }
        return nil, fmt.Errorf("acceptance allocation denied: %w", err)
    }
    recovery, durable := s.provider.(azureRecovery)""")])
amend(azure/"snp_pod.go", [("""info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(dir) || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("Azure SNP readback requires an absolute private directory")
	}""", """if err := privateSNPReadbackDirectory(dir); err != nil {
        return nil, err
    }""")])
for name in ("acceptance_readback.go", "acceptance_readback_test.go"):
    files[str(azure/name)] = str(args.fixtures.resolve() / name)
for name in ("acceptance_slot.go","acceptance_slot_test.go","slot_apiserver_test.go"):
    files[str(caa/name)] = str(args.fixtures.resolve() / name)
(out/"overlay.json").write_text(json.dumps({"Replace": files}, indent=2))

cloud = (out / "cloud.go").read_text()
order = [cloud.index(key) for key in ("sandbox.acceptanceUID != sandbox.azurePodUID", "preflight.ProbeAcceptanceReadback(",
                                     "s.claimSlot(", "ctx = recovery.AzureSNPCreateScope(", "s.provider.CreateInstance(")]
if order != sorted(order):
    raise ValueError("acceptance checks must precede ARM allocation")
