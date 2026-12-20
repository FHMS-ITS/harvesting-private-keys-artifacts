package dbtest

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"testing"
)

func TestHelpersMountDataDirOnTmpfs(t *testing.T) {
	cases := []struct {
		name    string
		image   string
		dataDir string
		start   func(context.Context) (func(context.Context) error, error)
	}{
		{"postgres", postgresImage, "/var/lib/postgresql", startPostgres},
		{"clickhouse", clickHouseImage, "/var/lib/clickhouse", startClickHouse},
		{"rabbitmq", rabbitMQImage, "/var/lib/rabbitmq", startRabbitMQ},
		{"rabbitmq-mgmt", rabbitMQImage, "/var/lib/rabbitmq", startRabbitMQMgmt},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()

			before := runningTestcontainers(t, ctx, tc.image)
			term, err := tc.start(ctx)
			if err != nil {
				t.Fatalf("start %s: %v", tc.name, err)
			}
			t.Cleanup(func() {
				if err := term(ctx); err != nil {
					t.Errorf("terminate %s: %v", tc.name, err)
				}
			})
			after := runningTestcontainers(t, ctx, tc.image)

			var newIDs []string
			for id := range after {
				if _, ok := before[id]; !ok {
					newIDs = append(newIDs, id)
				}
			}
			if len(newIDs) == 0 {
				t.Fatalf("no new testcontainers %s container appeared after start", tc.name)
			}

			inspected := 0
			for _, id := range newIDs {
				vols, tmpfs, gone := inspectMounts(t, ctx, id)
				if gone {
					continue
				}
				inspected++
				if len(vols) != 0 {
					t.Errorf("%s container %s has volume mounts %v; want tmpfs-only so no anon volume can leak",
						tc.name, id[:12], vols)
				}
				if !contains(tmpfs, tc.dataDir) {
					t.Errorf("%s container %s has no tmpfs mounted at %s (tmpfs paths: %v)",
						tc.name, id[:12], tc.dataDir, tmpfs)
				}
			}
			if inspected == 0 {
				t.Fatalf("no %s container could be inspected (all vanished before inspect)", tc.name)
			}
		})
	}
}

func startPostgres(ctx context.Context) (func(context.Context) error, error) {
	_, term, err := StartPostgres(ctx)
	return term, err
}

func startClickHouse(ctx context.Context) (func(context.Context) error, error) {
	_, term, err := StartClickHouse(ctx)
	return term, err
}

func startRabbitMQ(ctx context.Context) (func(context.Context) error, error) {
	_, term, err := StartRabbitMQ(ctx)
	return term, err
}

func startRabbitMQMgmt(ctx context.Context) (func(context.Context) error, error) {
	_, _, term, err := StartRabbitMQMgmt(ctx)
	return term, err
}

func runningTestcontainers(t *testing.T, ctx context.Context, image string) map[string]struct{} {
	t.Helper()
	out, err := exec.CommandContext(ctx, "docker", "ps", "-q",
		"--filter", "label=org.testcontainers=true",
		"--filter", "ancestor="+image).Output()
	if err != nil {
		t.Fatalf("docker ps (%s): %v", image, err)
	}
	ids := make(map[string]struct{})
	for _, id := range strings.Fields(string(out)) {
		ids[id] = struct{}{}
	}
	return ids
}

func inspectMounts(t *testing.T, ctx context.Context, id string) (vols, tmpfs []string, gone bool) {
	t.Helper()
	const format = `{{range .Mounts}}{{if eq .Type "volume"}}` +
		`V {{.Destination}}{{"\n"}}{{end}}{{end}}` +
		`{{range $p, $o := .HostConfig.Tmpfs}}T {{$p}}{{"\n"}}{{end}}`
	cmd := exec.CommandContext(ctx, "docker", "inspect", "-f", format, id)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if strings.Contains(stderr.String(), "No such container") {
			return nil, nil, true
		}
		t.Fatalf("docker inspect %s: %v: %s", id, err, stderr.String())
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		switch {
		case strings.HasPrefix(line, "V "):
			vols = append(vols, strings.TrimPrefix(line, "V "))
		case strings.HasPrefix(line, "T "):
			tmpfs = append(tmpfs, strings.TrimPrefix(line, "T "))
		}
	}
	return vols, tmpfs, false
}

func contains(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}
