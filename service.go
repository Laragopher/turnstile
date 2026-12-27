package turnstile

import (
	"context"
	"fmt"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/date"
	"go.laravel.com/httpclient"
)

// Request is what [Verify] sends to Cloudflare, besides the secret key. Empty
// fields are not sent.
type Request struct {
	// Token is the response the widget produced.
	Token string
	// IP is the address of the visitor.
	IP string
	// IdempotencyKey lets the same token be verified again.
	IdempotencyKey string
}

// siteverifyResponse is the JSON Cloudflare answers.
type siteverifyResponse struct {
	Success     bool           `json:"success"`
	ChallengeTS string         `json:"challenge_ts"`
	Hostname    string         `json:"hostname"`
	ErrorCodes  []string       `json:"error-codes"`
	Action      string         `json:"action"`
	CData       string         `json:"cdata"`
	Metadata    map[string]any `json:"metadata"`
}

// Verify checks a token with Cloudflare and returns the [Challenge]. It does not
// call Cloudflare when the checks are disabled, in the testing environment, or
// after [Fake]; see [Fake] for the answers then. With the emulator on, it
// verifies the emulated tokens locally instead; see [EmulatorConfig].
//
// A failed token, including an expired or already used one, returns a challenge
// with Successful false. A backend or server error, such as a bad request,
// returns an [*InvalidChallengeError]. A failed HTTP call returns the framework error,
// wrapped. The ctx must carry the application.
func Verify(ctx context.Context, request Request) (*Challenge, error) {
	s := laravel.ServicesOf[*settings](ctx)

	var challenge *Challenge
	var err error
	switch {
	case s.fakes():
		challenge = s.fakeChallenge(ctx)
	case s.emulates():
		challenge, err = emulate(ctx, request.Token)
	default:
		challenge, err = s.siteverify(ctx, request)
	}
	if err != nil {
		return nil, err
	}
	if challenge.IsServerError() || challenge.IsBackendError() {
		return nil, &InvalidChallengeError{Challenge: challenge}
	}

	return challenge, nil
}

// siteverify posts the request to the configured endpoint and decodes the
// answer. Empty values are left out of the body.
func (s *settings) siteverify(ctx context.Context, request Request) (*Challenge, error) {
	body := map[string]any{}
	for name, value := range map[string]string{
		"secret": s.secretKey(), "response": request.Token, "remoteip": request.IP, "idempotency_key": request.IdempotencyKey,
	} {
		if value != "" {
			body[name] = value
		}
	}

	client := httpclient.AcceptJSON()
	if s.cfg.HTTP != nil {
		client = s.cfg.HTTP(client)
	}
	res, err := client.JSON(body).EnsureSuccessful().Post(ctx, s.cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("turnstile: the siteverify request failed: %w", err)
	}
	answer, err := res.JSON[siteverifyResponse]()
	if err != nil {
		return nil, fmt.Errorf("turnstile: the siteverify answer is not valid: %w", err)
	}

	solvedAt, err := time.Parse(time.RFC3339Nano, answer.ChallengeTS)
	if err != nil {
		solvedAt = date.Now(ctx)
	}
	hostname := answer.Hostname
	if hostname == "" {
		hostname = "localhost"
	}

	return &Challenge{
		Successful: answer.Success, Hostname: hostname, Action: answer.Action, CustomerData: answer.CData,
		Metadata: answer.Metadata, Errors: answer.ErrorCodes, SolvedAt: solvedAt,
	}, nil
}

// Fake makes [Verify] answer without calling Cloudflare, whatever the
// environment. The first call answers response, filling an empty Hostname with
// the host of the application URL and an empty SolvedAt with a second ago. Every
// later call fails with the duplicate error, like a spent token. Calling Fake
// again starts the sequence over. The ctx must carry the application.
func Fake(ctx context.Context, response Challenge) {
	s := laravel.ServicesOf[*settings](ctx)
	s.mu.Lock()
	defer s.mu.Unlock()

	s.fake, s.calls = response.clone(), 0
}

// fakeChallenge returns the answer of the fake for this call: the faked
// challenge first, a duplicate error afterwards. Without [Fake] it passes.
func (s *settings) fakeChallenge(ctx context.Context) *Challenge {
	s.mu.Lock()
	defer s.mu.Unlock()

	challenge := &Challenge{Successful: true}
	if s.fake != nil {
		challenge = s.fake.clone()
	}
	if challenge.Hostname == "" {
		challenge.Hostname = s.hostname
	}
	if challenge.SolvedAt.IsZero() {
		challenge.SolvedAt = date.Now(ctx).Add(-time.Second)
	}
	if s.calls > 0 {
		challenge.Successful, challenge.Errors = false, []string{"timeout-or-duplicate"}
	}
	s.calls++

	return challenge
}
