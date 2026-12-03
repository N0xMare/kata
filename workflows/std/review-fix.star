# review-fix — repo-agnostic structured code review + targeted fix loop.
#
# 1. `fix` refines the repository under review scope in an isolated writable workspace.
# 2. `review` inspects the changes read-only and emits a typed verdict
#    (`approved` | `changes_requested`) with concrete findings, looping until approved.
#
# Usage:
#   kata run review-fix --param scope="HEAD~1..HEAD" --param focus="correctness and edge cases"

load("kata/std.star", "agent_stage", "json_only")

fix = agent_stage(
    id = "fix",
    agent = "default",
    writable = True,
    prompt = (
        "Refine the code under review scope `{{ params.scope }}`.\n" +
        "Focus: {{ params.focus }}\n\n" +
        "{% if review.iteration > 0 %}Address every blocking finding from the reviewer (iteration {{ review.iteration }}):\n" +
        "{{ review.feedback }}\n\n{% else %}" +
        "Inspect the scope and prepare any obvious cleanups before review.\n\n{% endif %}" +
        json_only("{\"summary\": \"<what was updated>\"}")
    ),
    outputs = {
        "summary": "string",
    },
)

review = agent_stage(
    id = "review",
    agent = "reviewer",
    writable = False,
    depends_on = [fix],
    prompt = (
        "Review the repository changes for scope `{{ params.scope }}`.\n" +
        "Focus: {{ params.focus }}\n" +
        "Author notes: {{ stages.fix.parsed.summary }}\n\n" +
        "Return verdict `approved` if no blocking bugs/regressions remain, else `changes_requested`.\n\n" +
        json_only("{\"verdict\": \"approved|changes_requested|blocked\", \"feedback\": \"<concrete findings>\"}")
    ),
    produces = contract("review_verdict", {
        "verdict": field(enum("approved", "changes_requested", "blocked")),
        "feedback": field("string"),
    }),
)

review_loop = loop(
    body = fix,
    gate = review,
    max_iterations = 3,
    on_exhaustion = "escalate",
    gate_verdict = {
        "field": "verdict",
        "approve": ["approved"],
        "refine": ["changes_requested"],
        "block": ["blocked"],
    },
    bounds = [time_bound(1200000)],
)

workflow(
    "review-fix",
    description = "Structured code review and targeted fix loop between default and reviewer agents.",
    tags = ["std", "review", "loop"],
    worktree_isolated = True,
    params = {
        "scope": field("string", default = "HEAD~1..HEAD"),
        "focus": field("string", default = "correctness, security, and test coverage"),
    },
    root = [review_loop],
)
