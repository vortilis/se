// errors.go defines the shared licensing error taxonomy used by the online
// providers and validators. PermanentError marks a non-retryable 4xx rejection; the
// validator ends a license only on one that is the platform's own verdict (IsVerdict),
// everything else falls through to offline grace. maxResponseBodySize
// caps how many bytes a licensing API response body may occupy. Used by
// remote_client.go, validator.go and licenseservice.
package licensing

// The licensing platform's refusals of a license a hub already holds: the key is unknown,
// taken away or over; this hub holds no seat on it.
const (
	codeInvalidKey      = "invalid_key"
	codeMachineMismatch = "machine_mismatch"
)

// PermanentError indicates a non-retryable licensing error (4xx from the platform).
type PermanentError struct {
	StatusCode int
	Code       string // the platform's own `error` code; empty when the body carried none
	Message    string
}

func (e *PermanentError) Error() string { return e.Message }

// IsVerdict reports whether the platform itself judged the license. A 4xx alone does not say
// so: a corporate proxy answers 403 with a page of its own, and taking that for a refusal
// would end a good license at once. Anything but the two known codes counts as no answer, so
// the offline grace runs.
func (e *PermanentError) IsVerdict() bool {
	return e.Code == codeInvalidKey || e.Code == codeMachineMismatch
}

// maxResponseBodySize caps licensing API response body reads (defense against an
// oversized or malicious reply). 1 MB.
const maxResponseBodySize = 1 << 20
