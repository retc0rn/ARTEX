package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// ---- WS3 §4.3 rule 1: planner-driven exec-profile routing ----
//
// The planner routes an open intent to an execution profile (SSH hosts, the
// GPU box, …) via route_exec_profile. An override equal to the task binding
// (or clearing back to the default runner) applies immediately; an override
// that DIFFERS from the task binding parks the intent (payload
// exec_profile_pending — the engine's claim loop skips parked intents) and
// asks the operator, whose decision activates or drops the override.

// ExecProfileRef is the agent-side view of an execution profile.
type ExecProfileRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// ExecRouteBackend is wired by the server (nil = route_exec_profile reports
// unavailable). ResolveProfile accepts a profile name or decimal id and must
// refuse unknown or disabled profiles. TaskBinding returns the task's current
// binding (nil = default runner). SetRoute rewrites the intent payload keys
// (db.ExplorationStore.SetIntentExecRoute). EmitAsk posts the operator-ask
// activity for a pending override.
type ExecRouteBackend struct {
	ResolveProfile func(ref string) (*ExecProfileRef, error)
	TaskBinding    func() *ExecProfileRef
	SetRoute       func(intentID int64, active *int64, pending *ExecProfileRef, reason string) error
	EmitAsk        func(text string)
}

// SetExecRouter enables the route_exec_profile planner tool.
func (t *ToolSet) SetExecRouter(b *ExecRouteBackend) { t.execRouter = b }

func (t *ToolSet) routeExecProfile() actool.CoreTool {
	const name = "route_exec_profile"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Route an OPEN intent's command execution to a named execution profile (e.g. an SSH host: the external Kali box, the GPU hashcat server, a per-client internal VM). The intent's worker commands then run on that host instead of the default runner. " +
			"An override equal to the task's bound profile applies immediately; one that differs parks the intent for operator approval (it stays unclaimed until approved) — say why in reason. " +
			"Use profile \"default\" to clear an override back to the task binding. Only open (not yet running) intents can be routed. Use list-capable profile names exactly as the operator configured them.",
		Schema: obj(map[string]any{
			"intent_id": idp("the open intent node id to route"),
			"profile":   str("execution profile name or id, or \"default\" to clear the override"),
			"reason":    str("why this intent needs this profile (shown to the operator when approval is required)"),
		}, "intent_id", "profile", "reason"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				if t.execRouter == nil {
					return actool.Errorf("route_exec_profile is not enabled: no exec-profile router is wired on this run"), nil
				}
				var a struct {
					IntentID int64  `json:"intent_id"`
					Profile  string `json:"profile"`
					Reason   string `json:"reason"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf("invalid input: " + err.Error()), nil
				}
				if a.IntentID <= 0 {
					return actool.Errorf("intent_id must be a positive intent node id"), nil
				}
				if strings.TrimSpace(a.Profile) == "" {
					return actool.Errorf("profile is required (a profile name/id, or \"default\")"), nil
				}
				if strings.TrimSpace(a.Reason) == "" {
					return actool.Errorf("reason is required: it is shown to the operator when approval is needed"), nil
				}

				// Clearing back to the default runner never needs approval.
				if p := strings.ToLower(strings.TrimSpace(a.Profile)); p == "default" || p == "clear" || p == "0" {
					if err := t.execRouter.SetRoute(a.IntentID, nil, nil, ""); err != nil {
						return actool.Errorf(err.Error()), nil
					}
					return jsonResult(map[string]any{"intent_id": a.IntentID, "routed": "default", "approval": "none"})
				}

				prof, err := t.execRouter.ResolveProfile(strings.TrimSpace(a.Profile))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if prof == nil {
					return actool.Errorf(fmt.Sprintf("no enabled execution profile matches %q", a.Profile)), nil
				}

				binding := t.execRouter.TaskBinding()
				if binding != nil && binding.ID == prof.ID {
					// Same as the task binding: applies immediately, no approval.
					if err := t.execRouter.SetRoute(a.IntentID, &prof.ID, nil, a.Reason); err != nil {
						return actool.Errorf(err.Error()), nil
					}
					return jsonResult(map[string]any{
						"intent_id": a.IntentID, "routed": prof.Name,
						"approval": "none (matches the task binding)",
					})
				}

				// Differs from the task binding: park + operator approval.
				if err := t.execRouter.SetRoute(a.IntentID, nil, prof, a.Reason); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				bindingName := "the default runner"
				if binding != nil {
					bindingName = fmt.Sprintf("profile %q (id %d)", binding.Name, binding.ID)
				}
				if t.execRouter.EmitAsk != nil {
					t.execRouter.EmitAsk(fmt.Sprintf(
						"EXEC ROUTE APPROVAL: the planner proposes running intent #%d on exec profile %q (id %d) instead of %s. Reason: %s. Approve or reject via POST /api/tasks/{task}/intents/%d/exec-profile {\"approve\": true|false}. The intent is parked (unclaimed) until you decide.",
						a.IntentID, prof.Name, prof.ID, bindingName, a.Reason, a.IntentID))
				}
				return jsonResult(map[string]any{
					"intent_id": a.IntentID, "proposed": prof.Name,
					"approval": "pending operator approval; the intent is parked (unclaimed) until the operator decides",
				})
			})(ctx, in)
		},
	})
}

// parseExecProfileRef normalizes a tool argument: decimal id or name.
func parseExecProfileRef(ref string) (int64, string) {
	if id, err := strconv.ParseInt(ref, 10, 64); err == nil && id > 0 {
		return id, ""
	}
	return 0, ref
}
