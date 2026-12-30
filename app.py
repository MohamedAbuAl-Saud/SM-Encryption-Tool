import os

from flask import Flask, abort, redirect, render_template, request, url_for

from tools_core import registry

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or os.urandom(32)

TOOL_NAME = "Encryption & Decryption Tool"


@app.context_processor
def inject_globals():
    return {
        "tool_name": TOOL_NAME,
        "groups": registry.GROUPS,
    }


@app.route("/")
def index():
    first_group = next(iter(registry.GROUPS))
    first_op = registry.GROUPS[first_group]["ops"][0]["id"]
    return redirect(url_for("tool_page", group=first_group, op=first_op))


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
    return render_template("tool.html", group=group, spec=spec, op=op, values=values, result=result, error=error,
                           current_group=group, current_op=op["id"])


@app.errorhandler(404)
def not_found(error):
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5099")), debug=False)
