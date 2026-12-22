package bridge

import (
	"context"
	"errors"
	"time"
)

// Gate is how Brine asks its user. Brine implements it on top of its own
// approvals (orch.Gate): show the question, wait for an answer until ctx
// ends. Returning an error or false means deny.
type Gate interface {
	Ask(ctx context.Context, q Question) (approved bool, by string, err error)
}

// Question is what the user sees. Title and Body are already localised;
// Untrusted holds the server-provided text, to be shown as plain text only.
type Question struct {
	ID        string
	Title     string
	Body      string
	Untrusted string
	Deadline  time.Time
}

// ForwardApprovals runs until ctx ends: it long-polls Gunter for pending
// approvals and asks the Gate for each one, once. When the deadline passes
// without an answer Gunter denies on its own; ForwardApprovals then just
// stops waiting.
func ForwardApprovals(ctx context.Context, c *Client, g Gate, lang string) error {
	seen := map[string]time.Time{}
	for ctx.Err() == nil {
		list, err := c.Approvals(ctx, 25*time.Second)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
			continue
		}
		now := time.Now()
		for id, exp := range seen {
			if now.After(exp.Add(time.Minute)) {
				delete(seen, id)
			}
		}
		for _, a := range list {
			if _, ok := seen[a.ID]; ok {
				continue
			}
			seen[a.ID] = a.Expires
			go func(a Approval) {
				actx, cancel := context.WithDeadline(ctx, a.Expires)
				defer cancel()
				ok, by, err := g.Ask(actx, QuestionFor(a, lang))
				if err != nil || actx.Err() != nil {
					return // no answer: Gunter denies at the deadline
				}
				_ = c.Decide(ctx, a.ID, Decision{Approved: ok, By: by})
			}(a)
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil
	}
	return ctx.Err()
}

// QuestionFor builds the localised question for an approval.
func QuestionFor(a Approval, lang string) Question {
	t := Texts(lang)
	title := t["approval.call.title"]
	if a.Kind != "call" {
		title = t["approval.other.title"]
	}
	return Question{
		ID:        a.ID,
		Title:     title,
		Body:      Format(t["approval.body"], map[string]string{"server": a.Server, "tool": a.Tool}),
		Untrusted: a.ArgsPreview,
		Deadline:  a.Expires,
	}
}
