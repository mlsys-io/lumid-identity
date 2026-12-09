package common

// Minimal S3-compatible object store client (path-style, AWS SigV4).
// Configured via S3_SESSIONS_* env vars. If the endpoint is not set, Blobs
// is nil and all callers fall back to LONGBLOB storage (backward-compatible).

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Blobs is the global blobstore instance. nil = disabled (DB-only mode).
var Blobs *BlobStore

// ColdBlobs is the cold tier for session blobs: the NAS MinIO on tank that
// turns idle for more than the cold cutoff are moved to (2026-10-19). Read
// ONLY as a fallback when a key is missing from Blobs, and deleted alongside
// it; never written by the request path. nil = no cold tier.
var ColdBlobs *BlobStore

// ErrNotFound is returned by Get when the object does not exist, so a caller
// can tell "moved to the cold tier" apart from a transient store failure.
var ErrNotFound = errors.New("blob not found")

// BlobStore is a thin SigV4 S3 client for PUT/GET of gzip blobs.
type BlobStore struct {
	host   string // e.g. "objectstorage.eu-central-1.upcloudobjects.com"
	scheme string // "https" or "http"
	region string
	key    string
	secret string
	bucket string
	prefix string // always "claude-sessions/"
	client *http.Client
}

// InitBlobStore reads S3_SESSIONS_* env vars and initialises Blobs, and
// S3_SESSIONS_COLD_* for the optional cold tier (ColdBlobs).
// Called once from main before the HTTP server starts.
func InitBlobStore() {
	Blobs = blobStoreFromEnv("S3_SESSIONS")
	if Blobs == nil {
		log.Print("blobstore: S3_SESSIONS_ENDPOINT not set — session blobs stored in DB")
		return
	}
	log.Printf("blobstore: s3 enabled bucket=%s region=%s prefix=%s", Blobs.bucket, Blobs.region, Blobs.prefix)
	ColdBlobs = blobStoreFromEnv("S3_SESSIONS_COLD")
	if ColdBlobs != nil {
		log.Printf("blobstore: cold tier enabled host=%s bucket=%s region=%s", ColdBlobs.host, ColdBlobs.bucket, ColdBlobs.region)
	}
}

// blobStoreFromEnv builds a store from <env>_ENDPOINT/_REGION/_KEY/_SECRET/
// _BUCKET, or returns nil when <env>_ENDPOINT is unset.
func blobStoreFromEnv(env string) *BlobStore {
	raw := os.Getenv(env + "_ENDPOINT")
	if raw == "" {
		return nil
	}
	scheme := "https"
	host := strings.TrimPrefix(raw, "https://")
	if strings.HasPrefix(raw, "http://") {
		scheme = "http"
		host = strings.TrimPrefix(raw, "http://")
	}
	host = strings.TrimRight(host, "/")

	region := os.Getenv(env + "_REGION")
	if region == "" {
		// Extract region from UpCloud hostnames:
		//   objectstorage.{region}.upcloudobjects.com → last segment before ".upcloudobjects.com"
		//   {region}.upcloudobjects.com              → the lone prefix
		if strings.HasSuffix(host, ".upcloudobjects.com") {
			core := strings.TrimSuffix(host, ".upcloudobjects.com")
			if idx := strings.LastIndex(core, "."); idx >= 0 {
				region = core[idx+1:]
			} else {
				region = core
			}
		} else {
			region = "auto"
		}
	}

	return &BlobStore{
		host:   host,
		scheme: scheme,
		region: region,
		key:    os.Getenv(env + "_KEY"),
		secret: os.Getenv(env + "_SECRET"),
		bucket: os.Getenv(env + "_BUCKET"),
		prefix: "claude-sessions/",
		client: &http.Client{Timeout: 30 * time.Second},
	}
}

// TurnBlobKey returns the S3 key prefix for a given conv_key + turn_index.
// Each turn has three blobs under this prefix: request_meta.gz, new_messages.gz, response.gz.
func TurnBlobKey(convKey string, turnIndex int) string {
	return fmt.Sprintf("%s/%d", convKey, turnIndex)
}

// Put stores data at claude-sessions/{relKey}.
func (b *BlobStore) Put(relKey string, data []byte) error {
	return b.s3do("PUT", b.prefix+relKey, data)
}

// Get retrieves data from claude-sessions/{relKey}.
func (b *BlobStore) Get(relKey string) ([]byte, error) {
	return b.s3get(b.prefix + relKey)
}

// Exists reports whether claude-sessions/{relKey} is present (HEAD, no body).
func (b *BlobStore) Exists(relKey string) (bool, error) {
	req, err := b.signedRequest("HEAD", b.prefix+relKey, nil)
	if err != nil {
		return false, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == 404:
		return false, nil
	case resp.StatusCode >= 300:
		return false, fmt.Errorf("s3 HEAD %s: %d", relKey, resp.StatusCode)
	}
	return true, nil
}

// Delete removes claude-sessions/{relKey}. A missing object is not an error —
// S3 DELETE is idempotent (204/404 both mean "gone"), and the caller (session
// deletion) must not fail just because a blob was already removed or never
// wrote successfully in the first place (see putTurnBlobs' partial-failure
// fallback to DB storage).
func (b *BlobStore) Delete(relKey string) error {
	return b.s3delete(b.prefix + relKey)
}

// ── SigV4 helpers ───────────────────────────────────────────────────────────

func sha256hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func hmacsha256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func (b *BlobStore) signingKey(date string) []byte {
	kDate := hmacsha256([]byte("AWS4"+b.secret), []byte(date))
	kRegion := hmacsha256(kDate, []byte(b.region))
	kService := hmacsha256(kRegion, []byte("s3"))
	return hmacsha256(kService, []byte("aws4_request"))
}

func (b *BlobStore) signedRequest(method, objKey string, body []byte) (*http.Request, error) {
	return b.signedRequestQ(method, objKey, nil, body)
}

// canonicalQuery is SigV4's canonical query string: keys sorted, every byte but
// the unreserved set percent-encoded. url.Values.Encode sorts and escapes the
// same set except that it writes a space as '+'; a literal '+' is already
// %2B by then, so every remaining '+' is a space.
func canonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	return strings.ReplaceAll(q.Encode(), "+", "%20")
}

func (b *BlobStore) signedRequestQ(method, objKey string, query url.Values, body []byte) (*http.Request, error) {
	now := time.Now().UTC()
	dateTime := now.Format("20060102T150405Z")
	date := now.Format("20060102")

	if body == nil {
		body = []byte{}
	}
	bodyHash := sha256hex(body)

	cq := canonicalQuery(query)
	rawURL := fmt.Sprintf("%s://%s/%s/%s", b.scheme, b.host, b.bucket, objKey)
	if cq != "" {
		rawURL += "?" + cq
	}

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		return nil, err
	}

	// Required headers — must be in canonical (sorted) order.
	req.Header.Set("x-amz-content-sha256", bodyHash)
	req.Header.Set("x-amz-date", dateTime)

	var canonHeaders, signedHeaders string
	if method == "PUT" {
		req.Header.Set("Content-Type", "application/octet-stream")
		canonHeaders = "content-type:application/octet-stream\nhost:" + b.host +
			"\nx-amz-content-sha256:" + bodyHash + "\nx-amz-date:" + dateTime + "\n"
		signedHeaders = "content-type;host;x-amz-content-sha256;x-amz-date"
	} else {
		canonHeaders = "host:" + b.host +
			"\nx-amz-content-sha256:" + bodyHash + "\nx-amz-date:" + dateTime + "\n"
		signedHeaders = "host;x-amz-content-sha256;x-amz-date"
	}

	canonPath := "/" + b.bucket + "/" + objKey
	canonReq := method + "\n" + canonPath + "\n" + cq + "\n" + canonHeaders + "\n" + signedHeaders + "\n" + bodyHash

	credScope := date + "/" + b.region + "/s3/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + dateTime + "\n" + credScope + "\n" + sha256hex([]byte(canonReq))

	sig := hex.EncodeToString(hmacsha256(b.signingKey(date), []byte(stringToSign)))
	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s,SignedHeaders=%s,Signature=%s",
		b.key, credScope, signedHeaders, sig))

	return req, nil
}

func (b *BlobStore) s3do(method, objKey string, body []byte) error {
	req, err := b.signedRequest(method, objKey, body)
	if err != nil {
		return err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		rb, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("s3 %s %s: %d %s", method, objKey, resp.StatusCode, strings.TrimSpace(string(rb)))
	}
	return nil
}

func (b *BlobStore) s3get(objKey string) ([]byte, error) {
	req, err := b.signedRequest("GET", objKey, nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, objKey)
	}
	if resp.StatusCode >= 300 {
		rb, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("s3 GET %s: %d %s", objKey, resp.StatusCode, strings.TrimSpace(string(rb)))
	}
	return io.ReadAll(resp.Body)
}

func (b *BlobStore) s3delete(objKey string) error {
	req, err := b.signedRequest("DELETE", objKey, nil)
	if err != nil {
		return err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// 404 is success here — see Delete's own doc comment.
	if resp.StatusCode >= 300 && resp.StatusCode != 404 {
		rb, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("s3 DELETE %s: %d %s", objKey, resp.StatusCode, strings.TrimSpace(string(rb)))
	}
	return nil
}

// ── Archive prefix ──────────────────────────────────────────────────────────

// ArchivePrefix is where retention sweeps park cold rows. Deliberately a
// SIBLING of the session-blob prefix, not a child: `claude-sessions/` holds
// live blobs that a transcript read can still fault in, and the nightly
// lifecycle rules that apply there must not apply to archived rows, which are
// the only surviving copy once the DB rows are gone.
const ArchivePrefix = "archive/"

// PutArchive stores data at archive/{relKey}.
//
// Separate from Put because Put hard-codes the claude-sessions/ prefix. A
// retention sweep writing through Put would bury archives under the live blob
// prefix, where a session delete walking that prefix could remove them.
func (b *BlobStore) PutArchive(relKey string, data []byte) error {
	return b.s3do("PUT", ArchivePrefix+relKey, data)
}

// GetArchive retrieves data from archive/{relKey}, for restoring a swept range.
func (b *BlobStore) GetArchive(relKey string) ([]byte, error) {
	return b.s3get(ArchivePrefix + relKey)
}

// ListArchive returns every key under archive/{relPrefix}, relative to
// archive/ (so each can be passed straight back to GetArchive). It pages
// through ListObjectsV2 with the continuation token.
func (b *BlobStore) ListArchive(relPrefix string) ([]string, error) {
	var keys []string
	token := ""
	for page := 0; page < 10000; page++ {
		q := url.Values{"list-type": {"2"}, "prefix": {ArchivePrefix + relPrefix}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		req, err := b.signedRequestQ("GET", "", q, nil)
		if err != nil {
			return nil, err
		}
		resp, err := b.client.Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("s3 LIST %s: %d %s", relPrefix, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var out struct {
			Contents []struct {
				Key string `xml:"Key"`
			} `xml:"Contents"`
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
		}
		if err := xml.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("s3 LIST %s: decode: %w", relPrefix, err)
		}
		for _, c := range out.Contents {
			keys = append(keys, strings.TrimPrefix(c.Key, ArchivePrefix))
		}
		if !out.IsTruncated || out.NextContinuationToken == "" {
			return keys, nil
		}
		token = out.NextContinuationToken
	}
	return nil, fmt.Errorf("s3 LIST %s: too many pages", relPrefix)
}
