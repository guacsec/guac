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
)

// Each ingested document creates its own DepsClient. All of them must be able
// to record metrics, not just the first one created in the process.
func TestNewDepsClientsCanAllRecordMetrics(t *testing.T) {
	ctx := context.Background()
	for i := 1; i <= 3; i++ {
		d, err := NewDepsClient(ctx)
		if err != nil {
			t.Fatalf("NewDepsClient #%d: %v", i, err)
		}
		if err := d.Metrics.AddCounter(ctx, GetVersionErrorsCounter, 1, "npm", "", "left-pad"); err != nil {
			t.Errorf("client #%d: AddCounter(%s): %v", i, GetVersionErrorsCounter, err)
		}
	}
}
