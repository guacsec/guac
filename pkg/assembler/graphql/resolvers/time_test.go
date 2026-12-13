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

package resolvers_test

import (
	"context"
	"testing"

	"github.com/99designs/gqlgen/client"
	"github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/handler/transport"

	"github.com/guacsec/guac/pkg/assembler/backends"
	_ "github.com/guacsec/guac/pkg/assembler/backends/keyvalue"
	"github.com/guacsec/guac/pkg/assembler/graphql/generated"
	"github.com/guacsec/guac/pkg/assembler/graphql/resolvers"
)

// A zero time is a value, not a missing one: fields declared Time! must return
// it instead of failing the query with null.
func TestZeroTimeIsReturned(t *testing.T) {
	backend, err := backends.Get("keyvalue", context.Background(), nil)
	if err != nil {
		t.Fatalf("could not get backend: %v", err)
	}
	srv := handler.New(generated.NewExecutableSchema(generated.Config{
		Resolvers: &resolvers.Resolver{Backend: backend},
	}))
	srv.AddTransport(transport.POST{})
	c := client.New(srv)

	var ingested struct {
		IngestSource      struct{ SourceNameID string }
		IngestHasMetadata string
	}
	err = c.Post(`mutation {
		ingestSource(source: {sourceInput: {type: "git", namespace: "github.com/googleapis", name: "google-cloud-go"}}) { sourceNameID }
		ingestHasMetadata(
			subject: {source: {sourceInput: {type: "git", namespace: "github.com/googleapis", name: "google-cloud-go"}}}
			pkgMatchType: {pkg: ALL_VERSIONS}
			hasMetadata: {
				key: "key", value: "value", justification: "j",
				origin: "o", collector: "c", documentRef: "d",
				timestamp: "0001-01-01T00:00:00Z"
			}
		)
	}`, &ingested)
	if err != nil {
		t.Fatalf("ingest failed: %v", err)
	}

	var queried struct {
		HasMetadata []struct{ Timestamp string }
	}
	if err := c.Post(`{ HasMetadata(hasMetadataSpec: {}) { timestamp } }`, &queried); err != nil {
		t.Fatalf("query failed: %v", err)
	}
	if len(queried.HasMetadata) != 1 {
		t.Fatalf("got %d results, want 1", len(queried.HasMetadata))
	}
	if got, want := queried.HasMetadata[0].Timestamp, "0001-01-01T00:00:00Z"; got != want {
		t.Errorf("timestamp = %q, want %q", got, want)
	}
}
