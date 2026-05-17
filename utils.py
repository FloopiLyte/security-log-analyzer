import json
def write_json(message):
    with open("write_json.json", "w", encoding="utf-8")as file:
        json.dump(message, file, indent=4)