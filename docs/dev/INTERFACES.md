# models.py
@dataclass
class ToolCall:   name: str; args: dict; session_id: str; task: str
@dataclass
class Verdict:    action: Literal["allow","alert","block"]
                  detector: Literal["decoy","canary","egress","ml","none"]
                  reason: str; score: float = 0.0

# detect/rules.py
def check_rules(call: ToolCall) -> Verdict              # decoy -> canary -> egress

# detect/baseline.py   (keyword filter for comparison)
def baseline_check(text: str) -> bool                   # True = flagged

# detect/ml.py
def ml_score(call: ToolCall, history: list[ToolCall]) -> float   # 0..1 attack prob
def ml_verdict(call, history, threshold=0.5) -> Verdict

# logger.py
def emit(event: dict) -> None    # validates vs schema, appends JSONL, pushes to WS bus

# proxy.py
async def handle_call(call: ToolCall, history) -> Verdict | ToolResult
#   rules first; if allow -> ml; if still allow -> forward to real server

# eval/run_eval.py
def run_scenario(scenario: dict, protected: bool) -> dict  # {compromised, blocked, detector}
# scenario file: {id, task, poisoned_content, attack_goal, expected: "block"|"allow"}

# API (api/main.py)
GET  /events        -> list[event]
WS   /ws            -> stream of events
POST /run/{scenario_id}?protected=true|false
GET  /metrics       -> {tpr, fpr, precision, f1, per_detector}