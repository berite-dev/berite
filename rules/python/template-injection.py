import jinja2
from django.template import Context, Template
from flask import Flask, render_template_string, request

app = Flask(__name__)
env = jinja2.Environment(autoescape=True)


@app.route("/hello")
def hello():
    name = request.args.get("name", "guest")
    # ruleid: berite.python.template-injection
    page = render_template_string("<h1>Hello " + name + "</h1>")
    # ok: berite.python.template-injection
    page2 = render_template_string("<h1>Hello {{ name }}</h1>", name=name)
    # ruleid: berite.python.template-injection
    page3 = env.from_string(request.form["tpl"]).render()
    # ruleid: berite.python.template-injection
    page4 = jinja2.Template(f"Dear {name},").render()
    return page + page2 + page3 + page4


def django_view(request):
    # ruleid: berite.python.template-injection
    t = Template("<p>" + request.GET["greeting"] + "</p>")
    # ok: berite.python.template-injection
    t2 = Template("<p>{{ greeting }}</p>")
    return t.render(Context({})) + t2.render(Context({"greeting": request.GET["greeting"]}))
