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

package simpledb

import (
	"context"
	"testing"

	pb "github.com/guacsec/guac/pkg/collectsub/collectsub"
)

func TestGetCollectEntries(t *testing.T) {
	ctx := context.Background()

	db, err := NewSimpleDb()
	if err != nil {
		t.Fatalf("unable to create db: %v", err)
	}
	err = db.AddCollectEntries(ctx, []*pb.CollectEntry{
		{Type: pb.CollectDataType_DATATYPE_GIT, Value: "git+https://github.com/guacsec/guac"},
		{Type: pb.CollectDataType_DATATYPE_OCI, Value: "ghcr.io/guacsec/guac"},
	})
	if err != nil {
		t.Fatalf("unable to add entries: %v", err)
	}

	tests := []struct {
		name    string
		filters []*pb.CollectEntryFilter
		want    []string
		wantErr bool
	}{{
		name:    "glob matches value of the same type",
		filters: []*pb.CollectEntryFilter{{Type: pb.CollectDataType_DATATYPE_GIT, Glob: "*github.com/*"}},
		want:    []string{"git+https://github.com/guacsec/guac"},
	}, {
		name:    "glob matches value of another type only",
		filters: []*pb.CollectEntryFilter{{Type: pb.CollectDataType_DATATYPE_PURL, Glob: "*"}},
		want:    nil,
	}, {
		name: "multiple filters",
		filters: []*pb.CollectEntryFilter{
			{Type: pb.CollectDataType_DATATYPE_GIT, Glob: "*"},
			{Type: pb.CollectDataType_DATATYPE_OCI, Glob: "ghcr.io/*"},
		},
		want: []string{"git+https://github.com/guacsec/guac", "ghcr.io/guacsec/guac"},
	}, {
		name:    "invalid glob returns an error instead of panicking",
		filters: []*pb.CollectEntryFilter{{Type: pb.CollectDataType_DATATYPE_GIT, Glob: "[abc"}},
		wantErr: true,
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := db.GetCollectEntries(ctx, tt.filters, 0)
			if (err != nil) != tt.wantErr {
				t.Fatalf("GetCollectEntries() error = %v, wantErr %v", err, tt.wantErr)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("GetCollectEntries() returned %d entries, want %d", len(got), len(tt.want))
			}
			for i, e := range got {
				if e.Value != tt.want[i] {
					t.Errorf("entry %d = %q, want %q", i, e.Value, tt.want[i])
				}
			}
		})
	}
}
