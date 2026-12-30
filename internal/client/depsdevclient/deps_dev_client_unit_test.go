//
// Copyright 2026 The GUAC Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package depsdevclient

import (
	"context"
	"testing"
	"time"

	pb "deps.dev/api/v3"
	"github.com/google/go-cmp/cmp"
	model "github.com/guacsec/guac/pkg/assembler/clients/generated"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestProjectKeyHandlesGitScheme(t *testing.T) {
	d := &DepsClient{}

	tests := []struct {
		name   string
		url    string
		wantID string
	}{
		{
			name:   "bare git scheme from deps.dev",
			url:    "git://github.com/debug-js/debug.git",
			wantID: "github.com/debug-js/debug",
		},
		{
			name:   "uppercase bare GIT scheme",
			url:    "GIT://github.com/debug-js/debug.git",
			wantID: "github.com/debug-js/debug",
		},
		{
			name:   "mixed-case bare Git scheme",
			url:    "Git://github.com/debug-js/debug.git",
			wantID: "github.com/debug-js/debug",
		},
		{
			name:   "https scheme unchanged",
			url:    "https://github.com/vercel/ms",
			wantID: "github.com/vercel/ms",
		},
		{
			name:   "spdx git+https scheme unchanged",
			url:    "git+https://github.com/isaacs/minimatch.git",
			wantID: "github.com/isaacs/minimatch",
		},
		{
			name:   "plain http scheme from deps.dev",
			url:    "http://github.com/celery/py-amqp",
			wantID: "github.com/celery/py-amqp",
		},
		{
			name:   "uppercase HTTP scheme",
			url:    "HTTP://github.com/celery/py-amqp",
			wantID: "github.com/celery/py-amqp",
		},
		{
			name:   "scp-like ssh syntax from deps.dev",
			url:    "git@github.com:goinstant/buffer-equal-constant-time.git",
			wantID: "github.com/goinstant/buffer-equal-constant-time",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ver := &pb.Version{
				Links: []*pb.Link{
					{Label: sourceRepo, Url: tt.url},
				},
			}
			got := d.projectKey(ver)
			if got == nil {
				t.Fatalf("projectKey(%q) = nil, want %q", tt.url, tt.wantID)
			}
			if got.Id != tt.wantID {
				t.Errorf("projectKey(%q).Id = %q, want %q", tt.url, got.Id, tt.wantID)
			}
		})
	}
}

func TestCollectAdditionalMetadataHandlesGitScheme(t *testing.T) {
	ctx := context.Background()
	ns := ""
	ver := "4.4.3"

	versionKey, err := getVersionKey("npm", &ns, "debug", &ver)
	if err != nil {
		t.Fatalf("getVersionKey failed: %v", err)
	}

	projectKey := &pb.ProjectKey{Id: "github.com/debug-js/debug"}
	scanTime := time.Date(2026, 8, 24, 0, 0, 0, 0, time.UTC)

	d := &DepsClient{
		versions: map[string]*pb.Version{
			versionKey.String(): {
				Links: []*pb.Link{
					{Label: sourceRepo, Url: "git://github.com/debug-js/debug.git"},
				},
			},
		},
		projectInfoMap: map[string]*pb.Project{
			projectKey.String(): {
				ProjectKey: projectKey,
				Scorecard: &pb.Project_Scorecard{
					OverallScore: 2.6,
					Date:         timestamppb.New(scanTime),
					Scorecard: &pb.Project_Scorecard_ScorecardDetails{
						Version: "v5.0.0",
						Commit:  "abc123",
					},
					Checks: []*pb.Project_Scorecard_Check{
						{Name: "Maintained", Score: 1},
					},
				},
			},
		},
		ingestedSource: map[string]*model.SourceInputSpec{},
	}

	pkgComponent := &PackageComponent{}
	if err := d.collectAdditionalMetadata(ctx, "npm", &ns, "debug", &ver, pkgComponent); err != nil {
		t.Fatalf("collectAdditionalMetadata failed: %v", err)
	}

	wantSrc := &model.SourceInputSpec{
		Type:      "git",
		Namespace: "github.com/debug-js",
		Name:      "debug",
	}
	if diff := cmp.Diff(wantSrc, pkgComponent.Source); diff != "" {
		t.Errorf("Source mismatch (-want +got):\n%s", diff)
	}
	if pkgComponent.Scorecard == nil {
		t.Fatalf("expected Scorecard to be populated, got nil")
	}
	if pkgComponent.Scorecard.AggregateScore != float64(float32(2.6)) {
		t.Errorf("AggregateScore = %v, want ~2.6", pkgComponent.Scorecard.AggregateScore)
	}
}

func TestNormalizeSourceRepoURL(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"git://github.com/debug-js/debug.git", "git+git://github.com/debug-js/debug.git"},
		{"GIT://github.com/debug-js/debug.git", "git+git://github.com/debug-js/debug.git"},
		{"http://github.com/celery/py-amqp", "https://github.com/celery/py-amqp"},
		{"HTTP://github.com/celery/py-amqp", "https://github.com/celery/py-amqp"},
		{"Http://github.com/celery/py-amqp", "https://github.com/celery/py-amqp"},
		{"git@github.com:goinstant/buffer-equal-constant-time.git", "git+ssh://git@github.com/goinstant/buffer-equal-constant-time.git"},
		{"git@gitlab.com:/group/project.git", "git+ssh://git@gitlab.com/group/project.git"},
		// already accepted by helpers.VcsToSrc: left alone
		{"https://github.com/vercel/ms", "https://github.com/vercel/ms"},
		{"git+https://github.com/isaacs/minimatch.git", "git+https://github.com/isaacs/minimatch.git"},
		{"git+ssh://git@github.com/DABH/colors.js.git", "git+ssh://git@github.com/DABH/colors.js.git"},
		// too short or opaque to carry a scheme: left alone
		{"git:", "git:"},
		{"git:/", "git:/"},
		{"http:/", "http:/"},
		// not scp-like: no user, no path, or a slash before the @
		{"github.com:owner/repo", "github.com:owner/repo"},
		{"git@github.com", "git@github.com"},
		{"git@github.com:", "git@github.com:"},
		{"owner/repo@github.com:x", "owner/repo@github.com:x"},
	}
	for _, tt := range tests {
		if got := normalizeSourceRepoURL(tt.in); got != tt.want {
			t.Errorf("normalizeSourceRepoURL(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestProjectKeyRejectsHTTPOnUnknownHost(t *testing.T) {
	d := &DepsClient{}
	ver := &pb.Version{Links: []*pb.Link{{Label: sourceRepo, Url: "http://example.com/owner/repo"}}}
	if got := d.projectKey(ver); got != nil {
		t.Errorf("projectKey(http://example.com/owner/repo) = %q, want nil", got.Id)
	}
}
