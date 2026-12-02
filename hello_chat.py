import os
from dotenv import load_dotenv
from openai import OpenAI

load_dotenv()
client = OpenAI(
    base_url=os.environ["AZURE_OPENAI_BASE_URL"],
    api_key=os.environ["AZURE_OPENAI_API_KEY"],
)
MODEL = os.environ["AZURE_OPENAI_DEPLOYMENT"]

SYSTEM_PROMPT = "You are an helpful assistant."
history = []  # <- the conversation "memory" lives here, in YOUR script

while True:
    user_input = input("You: ").strip()
    if user_input.lower() in {"exit", "quit"}:
        break
    history.append({"role": "user", "content": user_input})

    response = client.responses.create(
        model=MODEL,
        instructions="You answer questions about everything.",  # the system prompt
        input=history,               # the WHOLE history, every time
        store=False,                 # don't keep the conversation on Azure's side
    )

    reply = response.output_text
    history.append({"role": "assistant", "content": reply})
    print(f"Agent: {reply}\n")
