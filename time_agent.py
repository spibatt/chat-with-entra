import json
import os
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dotenv import load_dotenv
from openai import OpenAI

load_dotenv()
client = OpenAI(
    base_url=os.environ["AZURE_OPENAI_BASE_URL"],
    api_key=os.environ["AZURE_OPENAI_API_KEY"],
)
MODEL = os.environ["AZURE_OPENAI_DEPLOYMENT"]
SYSTEM_PROMPT = (
    "You are a helpful assistant. For anything about the current date, "
    "time or weekday, use your tools. Never guess them."
)
MAX_TOOL_ROUNDS = 5  # safety limit: a stuck loop would cost money


# 1. The real Python function: the "hands"
def get_current_time(timezone: str) -> dict:
    try:
        now = datetime.now(ZoneInfo(timezone))
    except (ZoneInfoNotFoundError, ValueError):
        return {"error": f"Unknown timezone: {timezone}"}
    return {
        "timezone": timezone,
        "datetime": now.isoformat(timespec="seconds"),
        "weekday": now.strftime("%A"),
    }


# 2. The "menu" the model sees: name, description, parameters
TOOLS = [{
    "type": "function",
    "name": "get_current_time",
    "description": "Get the current date, time and weekday in a given IANA timezone.",
    "parameters": {
        "type": "object",
        "properties": {
            "timezone": {
                "type": "string",
                "description": "IANA timezone name, e.g. 'Europe/Berlin' or 'America/New_York'",
            }
        },
        "required": ["timezone"],
        "additionalProperties": False,
    },
    "strict": True,
}]

# 3. Allowlist: only these functions can ever run
AVAILABLE = {"get_current_time": get_current_time}

history = []

while True:
    user_input = input("You: ").strip()
    if user_input.lower() in {"exit", "quit"}:
        break
    history.append({"role": "user", "content": user_input})

    for _ in range(MAX_TOOL_ROUNDS):
        response = client.responses.create(
            model=MODEL,
            instructions=SYSTEM_PROMPT,
            input=history,
            tools=TOOLS,
            store=False,
        )
        calls = [item for item in response.output if item.type == "function_call"]
        if not calls:
            break  # no tool needed, so the model gave its final answer

        for call in calls:
            history.append(call)  # remember what the model asked for
            args = json.loads(call.arguments)
            print(f"  [tool] {call.name}({args})")  # so you can SEE it happen
            func = AVAILABLE.get(call.name)
            result = func(**args) if func else {"error": f"Unknown tool: {call.name}"}
            history.append({
                "type": "function_call_output",
                "call_id": call.call_id,
                "output": json.dumps(result),
            })
    else:
        print("Agent: (stopped: too many tool calls)\n")
        continue

    reply = response.output_text
    history.append({"role": "assistant", "content": reply})
    print(f"Agent: {reply}\n")
