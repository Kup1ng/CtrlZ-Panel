package hubingest

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// The memory sum of P5 6.3 counts the caches by name, so a cache it does not name takes memory no sum holds, as the query
// condition cache did. The server itself lists its settings, so the running one is asked which caches it has: a version that
// brings a new one fails here until somebody has said where its memory goes (6.3).

// knownCaches are the settings of the pinned version that size a cache, and why each leaves the sum right. The server names
// the settings of a nested element with a dot (query_cache.max_size_in_bytes); here every name is written with _ alone.
var knownCaches = map[string]string{
	"mark_cache_size":                "counted, from the profile",
	"index_mark_cache_size":          "counted, from the profile",
	"primary_index_cache_size":       "counted, from the profile",
	"compiled_expression_cache_size": "counted, fixed in ctrlz.xml",
	"query_condition_cache_size":     "switched off in ctrlz.xml",

	"compiled_expression_cache_elements_size": "a count of entries under the byte bound",
	"query_cache_max_entry_size_in_bytes":     "a bound of one entry of the query cache",
	"query_cache_max_entry_size_in_rows":      "a bound of one entry of the query cache",
	"page_cache_min_size":                     "the page cache is off: page_cache_max_size is 0",
	"page_cache_max_size":                     "off, held at 0 below",
	"index_uncompressed_cache_size":           "off, held at 0 below",

	"uncompressed_cache_size":                "cannot fill: use_uncompressed_cache is off and a reader cannot turn it on",
	"query_cache_max_size_in_bytes":          "cannot fill: use_query_cache is off and a reader cannot turn it on",
	"mmap_cache_size":                        "cannot fill: min_bytes_to_use_mmap_io is 0",
	"unique_key_index_cache_size_bytes":      "cannot fill: no table has a UNIQUE KEY",
	"unique_key_bitmap_cache_size_bytes":     "cannot fill: no table has a UNIQUE KEY",
	"vector_similarity_index_cache_size":     "cannot fill: no vector similarity index",
	"text_index_tokens_cache_size":           "cannot fill: no text index",
	"text_index_header_cache_size":           "cannot fill: no text index",
	"text_index_postings_cache_size":         "cannot fill: no text index",
	"iceberg_metadata_files_cache_size":      "cannot fill: no Iceberg table",
	"paimon_metadata_files_cache_size":       "cannot fill: no Paimon table",
	"parquet_metadata_cache_size":            "cannot fill: no Parquet source",
	"point_in_polygon_cache_size":            "cannot fill: no query uses pointInPolygon",
	"encryption_header_cache_size":           "cannot fill: no encrypted disk",
	"s3_credentials_provider_max_cache_size": "cannot fill: no S3",
	"openssl_server_session_cache_size":      "cannot fill: no TLS",
	"drop_distributed_cache_pool_size":       "threads of the distributed cache, which is not used",
	"drop_distributed_cache_queue_size":      "queue of the distributed cache, which is not used",
	"distributed_cache_write_pool_size":      "writes of the distributed cache, which is not used",
}

// qCaches reads every setting of the server that sizes a cache, ratios left out.
const qCaches = `SELECT name, value FROM system.server_settings
WHERE name LIKE '%cache%' AND name LIKE '%size%' AND name NOT LIKE '%ratio%'`

// cacheProblems judges the settings the server answered with: a cache that holds something and is not known, and the two
// of ctrlz.xml that did not take effect (an element the server does not know is ignored without a word).
func cacheProblems(values map[string]string) []string {
	var out []string
	for name, v := range values {
		if _, known := knownCaches[strings.ReplaceAll(name, ".", "_")]; !known && v != "0" {
			out = append(out, fmt.Sprintf("the server has a cache %s = %s that the memory of 6.3 does not know", name, v))
		}
	}
	for name, want := range map[string]string{"compiled_expression_cache_size": "8388608", "query_condition_cache_size": "0"} {
		if got, ok := values[name]; !ok || got != want {
			out = append(out, fmt.Sprintf("%s is %q on the server (read: %v), ctrlz.xml says %s", name, got, ok, want))
		}
	}
	// Off by the version's own default: a bumped image, or an element of ctrlz.xml, could turn one on.
	for _, name := range []string{"page_cache_max_size", "index_uncompressed_cache_size"} {
		if got, ok := values[name]; ok && got != "0" {
			out = append(out, fmt.Sprintf("%s is %s on the server, the memory of 6.3 takes it as off", name, got))
		}
	}
	slices.Sort(out)
	return out
}

// requireKnownCaches holds the running server to knownCaches. It is read as meterUser, the one user of the lab that may.
func requireKnownCaches(t *testing.T, lab *chLab) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	rows, err := lab.connAs(meterUser).Query(ctx, qCaches)
	if err != nil {
		t.Fatalf("the caches of the server: %v", err)
	}
	defer func() { _ = rows.Close() }()
	values := map[string]string{}
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			t.Fatalf("the caches of the server: %v", err)
		}
		values[name] = value
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("the caches of the server: %v", err)
	}
	for _, p := range cacheProblems(values) {
		t.Error(p)
	}
}

// TestACacheTheMemorySumDoesNotKnowIsNoticed holds the judge itself, which the mini test runs on a real server.
func TestACacheTheMemorySumDoesNotKnowIsNoticed(t *testing.T) {
	good := map[string]string{"compiled_expression_cache_size": "8388608", "query_condition_cache_size": "0", "mark_cache_size": "50331648",
		"a_later_cache_size": "0", "page_cache_max_size": "0", "index_uncompressed_cache_size": "0",
		"query_cache.max_size_in_bytes": "637534208"}
	if p := cacheProblems(good); len(p) != 0 {
		t.Errorf("the settings of the release have problems: %q", p)
	}
	for name, change := range map[string][2]string{
		"a cache a later version adds":       {"a_later_cache_size", "104857600"},
		"a nested one a later version adds":  {"later_cache.max_size_in_bytes", "104857600"},
		"the page cache turned on":           {"page_cache_max_size", "536870912"},
		"the index blocks kept unpacked":     {"index_uncompressed_cache_size", "1048576"},
		"the condition cache left on":        {"query_condition_cache_size", "106700800"},
		"the compiled code at its own bound": {"compiled_expression_cache_size", "134217728"},
	} {
		values := maps.Clone(good)
		values[change[0]] = change[1]
		if p := cacheProblems(values); len(p) != 1 {
			t.Errorf("%s: %q, want one problem", name, p)
		}
	}
}
