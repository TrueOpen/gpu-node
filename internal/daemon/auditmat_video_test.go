package daemon

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/imgvid"
)

func kindRegistry(kind string) imgvid.Registry {
	return imgvid.Registry{Models: map[string]json.RawMessage{"m": json.RawMessage(`{"calls_per_step":1,"kind":"` + kind + `"}`)}}
}

// A node says that it keeps the material of every order only when it does.
func TestMaterialProtocolVersionSaysWhatIsKept(t *testing.T) {
	video := &DiffusionWorker{cfg: DiffusionWorkerConfig{Service: &imgvid.Service{}, Registry: kindRegistry("video")}}
	image := &DiffusionWorker{cfg: DiffusionWorkerConfig{Service: &imgvid.Service{}, Registry: kindRegistry("image")}}
	speech := &DiffusionWorker{cfg: DiffusionWorkerConfig{Service: &imgvid.Service{}, Registry: imgvid.Registry{
		Models: map[string]json.RawMessage{"m": json.RawMessage(`{"calls_per_step":1,"kind":"speech","speech":{}}`)},
	}}}
	staged := &DiffusionWorker{cfg: DiffusionWorkerConfig{MM7Loopback: &imgvid.MM7LoopbackClient{}, Registry: kindRegistry("image")}}
	for _, c := range []struct {
		what      string
		diffusion *DiffusionWorker
		disk      bool
		want      string
	}{
		{"text", nil, false, materialProtocolV2},
		{"text with a disk copy", nil, true, materialProtocolV2},
		{"staged images", staged, false, materialProtocolV1},
		{"staged images with a disk copy", staged, true, materialProtocolV2},
		{"service images", image, false, materialProtocolV1},
		{"service images with a disk copy", image, true, materialProtocolV1},
		{"service speech", speech, false, materialProtocolV1},
		{"service speech with a disk copy", speech, true, materialProtocolV1},
		{"video", video, false, materialProtocolV1},
		{"video with a disk copy", video, true, materialProtocolV1},
	} {
		p := &AuditMaterialPlane{cfg: AuditMaterialPlaneConfig{Diffusion: c.diffusion}}
		if c.disk {
			p.cfg.DiskDir, p.cfg.DiskSecret = filepath.Join(t.TempDir(), "disk"), &auditmat.DiskSecret{Source: "test"}
		}
		if got := p.materialProtocolVersion(); got != c.want {
			t.Errorf("%s: %s, want %s", c.what, got, c.want)
		}
	}
}
