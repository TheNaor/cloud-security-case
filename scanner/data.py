import json


class MissingData(Exception):
    def __init__(self, api, reason):
        super().__init__(f"{api}: {reason}")
        self.api = api
        self.reason = reason


def load(path):
    with open(path) as handle:
        return json.load(handle)


def api(snapshot, name):
    response = snapshot.get(name)
    if response is None:
        raise MissingData(name, "not collected")
    if "Error" in response:
        raise MissingData(name, response["Error"].get("Code", "error"))
    return response
