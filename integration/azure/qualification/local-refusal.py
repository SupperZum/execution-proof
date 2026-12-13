"""Exercise StartVM and StopVM using a Go overlay and an in-memory Kubernetes response."""
import json
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parents[4] / "cloud-api-adaptor/src"
files = {
    "cloud-providers/azure/review_ctor.go": """
package azure
func ReviewNoARM(dir string) *azureProvider {
    return &azureProvider{serviceConfig: &Config{SNPExecutionProof: true, SNPReadbackDir: dir}}
}
""",
    "cloud-api-adaptor/pkg/adaptor/k8sops/review_ctor.go": """
package k8sops
import "k8s.io/client-go/kubernetes"
func ReviewPeer(c *kubernetes.Clientset) *PeerPodService {return &PeerPodService{client:c}}
""",
    "cloud-api-adaptor/pkg/adaptor/cloud/review_test.go": """
package cloud
import (
    "context"
    "io"
    "net/http"
    "strings"
    "testing"
    "github.com/stretchr/testify/require"
    "github.com/confidential-containers/cloud-api-adaptor/src/cloud-api-adaptor/pkg/adaptor/k8sops"
    "github.com/confidential-containers/cloud-api-adaptor/src/cloud-providers/azure"
    "github.com/confidential-containers/cloud-api-adaptor/src/cloud-providers/util/cloudinit"
    pb "github.com/kata-containers/kata-containers/src/runtime/protocols/hypervisor"
    "k8s.io/client-go/kubernetes"
    "k8s.io/client-go/rest"
)
type reviewTransport struct{}
func (reviewTransport) RoundTrip(req *http.Request) (*http.Response, error) {
    pod := `{"kind":"Pod","apiVersion":"v1","metadata":{"uid":"uid-old","name":"same-pod","namespace":"same-namespace"}}`
    return &http.Response{StatusCode:200,Header:http.Header{"Content-Type":{"application/json"}},
        Body:io.NopCloser(strings.NewReader(pod))},nil
}
func TestReviewRejectedBeforeARM(t *testing.T) {
    c,err := kubernetes.NewForConfig(&rest.Config{Host:"https://fixture.invalid",Transport:reviewTransport{}})
    require.NoError(t,err)
    s := diagnosticService(t,azure.ReviewNoARM(t.TempDir()+"/absent"))
    s.ppService = k8sops.ReviewPeer(c)
    sb := s.sandboxes["old"]
    const sid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    s.sandboxes[sid] = sb
    sb.cloudConfig = &cloudinit.CloudConfig{WriteFiles: []cloudinit.WriteFile{
        {Path:"/run/peerpod/apf.json", Content:`{"pod-name":"same-pod"}`},
    }}
    ctx := context.Background()
    _,err = s.StartVM(ctx,&pb.StartVMRequest{Id:sid})
    require.ErrorContains(t,err,"no such file or directory")
    _,err = s.StopVM(ctx,&pb.StopVMRequest{Id:sid})
    require.NoError(t,err)
    _,err = s.StartVM(ctx,&pb.StartVMRequest{Id:"replacement"})
    require.ErrorContains(t,err,"no such file or directory")
}
""",
}
with TemporaryDirectory() as tmp:
    mapping = {}
    for i, (path, content) in enumerate(files.items()):
        source = Path(tmp) / f"probe{i}.go"
        source.write_text(content)
        mapping[str(root / path)] = str(source)
    overlay = Path(tmp) / "overlay.json"
    overlay.write_text(json.dumps({"Replace": mapping}))
    run(["go", "test", "-race","-mod=readonly", "-count=1", "-v", "-overlay", overlay,
         "./pkg/adaptor/cloud", "-run", "^TestReviewRejectedBeforeARM$"],
        cwd=root / "cloud-api-adaptor", check=True)
