package main

import (
	"encoding/json"
	api "github.com/containerd/containerd/api/services/containers/v1"
	"google.golang.org/protobuf/types/known/anypb"
	"strings"
	"testing"
)

func TestProjection(t *testing.T) {
	uid, sid, cid := "pod", strings.Repeat("a", 64), strings.Repeat("b", 64)
	row := &api.Container{ID: cid, Image: "app@sha256:abc", Labels: map[string]string{podUID: uid, "io.cri-containerd.kind": "container"}}
	raw := `{"Version":"v1","Metadata":{"ID":"` + cid + `","SandboxID":"` + sid + `","ImageRef":"sha256:` + strings.Repeat("d", 64) + `","Config":{"metadata":{"name":"app"},"image":{"image":"app@sha256:abc","user_specified_image":"registry/app@sha256:123"},"labels":{"io.kubernetes.pod.uid":"pod"},"envs":["sensitive"]}}}`
	response := &api.ListContainersResponse{Containers: []*api.Container{row}}
	for i, input := range []string{raw, strings.Replace(raw, cid, sid, 1), strings.Replace(raw, sid, cid, 1), strings.Replace(raw, "pod\"}", "bad\"}", 1), strings.Replace(raw, "abc", "bad", 1), strings.Replace(raw, "ImageRef", "missing", 1), strings.Replace(raw, "sha256:", "other:", 1), strings.Replace(raw, `"name"`, `"attempt":1,"name"`, 1), "{}"} {
		row.Extensions = map[string]*anypb.Any{extension: {Value: []byte(input)}}
		value, err := project(response, uid, sid)
		out, _ := json.Marshal(value)
		if (err == nil) != (i == 0) || strings.Contains(string(out), "sensitive") {
			t.Fatalf("projection %d: %v", i, err)
		}
		if i == 0 {
			if value["image"].(map[string]string)["userSpecifiedImage"] != "registry/app@sha256:123" {
				t.Fatal("original kubelet image lost")
			}
			if value["imageRef"] != "sha256:"+strings.Repeat("d", 64) {
				t.Fatal("missing image config digest")
			}
			if _, err := project(&api.ListContainersResponse{Containers: []*api.Container{row, row}}, uid, sid); err == nil {
				t.Fatal("duplicate")
			}
		}
	}
}

func TestSanitizedObservation(t *testing.T) {
	result := observation([]byte(`{"process":{"env":["HOME=/","PATH=/bin","HOSTNAME=test","SECRET=fixture"],"args":["fixture"]}}`))
	raw, _ := json.Marshal(result)
	if len(result) != 4 || strings.Contains(string(raw), "fixture") || strings.Contains(string(raw), "SECRET") {
		t.Fatal("unsafe OCI observation")
	}
}
