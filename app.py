import os

from flask import Flask, abort, render_template, request

from tools_core import registry

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or os.urandom(32)

TOOL_NAME = "Encryption & Decryption Tool"
TOOL_NAME_AR = "أداة تشفير وفك تشفير"


@app.context_processor
def inject_globals():
    return {
        "tool_name": TOOL_NAME,
        "tool_name_ar": TOOL_NAME_AR,
        "groups": [(name, spec["title"]) for name, spec in registry.GROUPS.items()],
    }


@app.route("/")
def index():
    return render_template("index.html", specs=registry.GROUPS)


@app.route("/tool/<group>", methods=["GET", "POST"])
def tool_page(group):
    spec = registry.group_spec(group)
    if not spec:
        abort(404)
    values = dict(request.values)
    requested = values.get("op") or spec["ops"][0]["id"]
    spec, op = registry.operation(group, requested)
    should_run = "run" in values or any(values.get(field) for field in op["fields"])
    result = None
    error = ""
    if should_run:
        try:
            result = registry.run_operation(op, values)
        except ValueError as exc:
            error = str(exc)
        except Exception as exc:
            error = "{}: {}".format(type(exc).__name__, exc)
    return render_template("tool.html", group=group, spec=spec, op=op, values=values, result=result, error=error)


@app.errorhandler(404)
def not_found(error):
    return render_template("index.html", specs=registry.GROUPS), 404


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5099")), debug=False)
