// Read the immutable CRI request from containerd metadata, never from a task RPC.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	api "github.com/containerd/containerd/api/services/containers/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

const podUID = "io.kubernetes.pod.uid"
const extension = "io.cri-containerd.container.metadata"

var id = regexp.MustCompile("^[0-9a-f]{64}$")

type request struct {
	Version  string
	Metadata struct {
		ID, SandboxID, ImageRef string
		Config                  struct {
			Metadata *struct {
				Name    string
				Attempt uint32
			}
			Image struct {
				Image              string
				UserSpecifiedImage string `json:"user_specified_image"`
			}
			Labels map[string]string
		}
	}
}

// Capture only one-way fingerprints of the allowlisted OCI fields. Never
// return the full spec, environment, annotations or command line.
func observation(raw []byte) map[string]string {
	var spec struct {
		Process struct {
			Env  []string
			Args []string
		}
	}
	if json.Unmarshal(raw, &spec) != nil {
		return nil
	}
	out := map[string]string{}
	for _, item := range spec.Process.Env {
		key, _, ok := strings.Cut(item, "=")
		if ok && (key == "HOME" || key == "HOSTNAME" || key == "PATH") {
			if _, seen := out[key]; seen {
				return nil
			}
			out[key] = fmt.Sprintf("%x", sha256.Sum256([]byte(item)))
		}
	}
	args, _ := json.Marshal(spec.Process.Args)
	out["argv"] = fmt.Sprintf("%x", sha256.Sum256(args))
	return out
}

func project(reply *api.ListContainersResponse, uid, sid string) (map[string]any, error) {
	var result map[string]any
	for _, row := range reply.Containers {
		if row.Labels["io.cri-containerd.kind"] == "sandbox" && row.ID == sid {
			continue
		}
		var r request
		if result != nil || row.Labels[podUID] != uid || row.Labels["io.cri-containerd.kind"] != "container" ||
			!id.MatchString(row.ID) || json.Unmarshal(row.Extensions[extension].GetValue(), &r) != nil ||
			r.Version != "v1" || r.Metadata.ID != row.ID || r.Metadata.SandboxID != sid {
			return nil, errors.New("containerd identity conflict")
		}
		cfg := r.Metadata.Config
		if cfg.Metadata == nil || cfg.Metadata.Attempt != 0 || cfg.Labels[podUID] != uid ||
			cfg.Metadata.Name == "" || cfg.Image.Image == "" ||
			!strings.HasPrefix(r.Metadata.ImageRef, "sha256:") || !id.MatchString(strings.TrimPrefix(r.Metadata.ImageRef, "sha256:")) ||
			(row.Image != cfg.Image.Image && row.Image != r.Metadata.ImageRef) {
			return nil, errors.New("containerd request conflict")
		}
		spec := map[string]string{"image": cfg.Image.Image}
		if cfg.Image.UserSpecifiedImage != "" {
			spec["userSpecifiedImage"] = cfg.Image.UserSpecifiedImage
		}
		result = map[string]any{"id": row.ID, "podSandboxId": sid, "metadata": map[string]any{"name": cfg.Metadata.Name, "attempt": cfg.Metadata.Attempt},
			"labels": map[string]string{podUID: uid}, "image": spec, "imageRef": r.Metadata.ImageRef, "oci_sha256": observation(row.Spec.GetValue())}
	}
	if result == nil {
		return nil, errors.New("containerd request absent")
	}
	return result, nil
}

func main() {
	if len(os.Args) != 3 || !regexp.MustCompile("^[0-9a-f-]{36}$").MatchString(os.Args[1]) || !id.MatchString(os.Args[2]) {
		os.Exit(2)
	}
	uid, sid := os.Args[1], os.Args[2]
	conn, err := grpc.NewClient("unix:///run/cri.sock", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		os.Exit(3)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "containerd-namespace", "k8s.io")
	reply, err := api.NewContainersClient(conn).List(ctx, &api.ListContainersRequest{Filters: []string{`labels."io.kubernetes.pod.uid"=="` + uid + `"`}})
	if err != nil {
		os.Exit(4)
	}
	result, err := project(reply, uid, sid)
	if err != nil {
		os.Exit(5)
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(6)
	}
}
