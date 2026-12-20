"""Turn the four product switches into the files a team would actually commit.

Each switch changes a small, known set of files. With every switch off, the
output is byte-for-byte the "today" files checked into this branch, so the
diff the console shows is exactly the change a customer would make.

  containers  base images in both Dockerfiles
  libraries   Maven settings, pip index, build secrets, CI credentials
  remediated  remediated Maven/pip indexes, the remediated Spring Boot parent, and
              remediated builds of the libraries that parent manages (needs libraries)
  actions     every `uses:` line in CI, plus .chainguard/actions.yaml

Stdlib only; Python 3.9+.
"""
import configparser, difflib, os, re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SWITCHES = ["containers", "libraries", "remediated", "actions"]
SERVICES = ["payments-api", "fraud-scoring"]
CG_HOST = "libraries.cgr.dev"


def load_config(path=None):
    """kit.ini is the shared default, checked in. kit.local.ini, if there, is your own copy's
    settings (customer, org, repo) and is never committed: any key it sets replaces kit.ini's."""
    cp = configparser.ConfigParser()
    read = cp.read([path] if path else [os.path.join(ROOT, "kit.ini"), os.path.join(ROOT, "kit.local.ini")])
    g = lambda s, k, d: cp.get(s, k, fallback=d)
    return {
        "sources": [os.path.basename(p) for p in read],
        "customer": g("customer", "name", "Ledgerstone Bank"),
        "short": g("customer", "short_name", "Ledgerstone"),
        "industry": g("customer", "industry", "regional commercial bank"),
        "org": g("chainguard", "org", ""),
        "registry": g("chainguard", "image_registry", "cgr.dev/chainguard").rstrip("/"),
        "repo": g("github", "repo", ""),
        "ci_branch_prefix": g("github", "ci_branch_prefix", "demo/"),
        "spring_boot": g("libraries", "spring_boot_version", "3.2.12"),
        "spring_boot_remediated": g("libraries", "spring_boot_remediated", "3.2.12-0.cgr.1"),
        "remediated_properties": pairs(g("libraries", "remediated_properties", "")),
        "remediated_pins": pairs(g("libraries", "remediated_pins", "")),
        "port": int(g("server", "port", "8787")),
        "token_ttl": g("server", "pull_token_ttl", "8h"),
        "pipeline": {
            "ci": g("pipeline", "ci", "GitHub Actions").strip(),
            "artifact_manager": g("pipeline", "artifact_manager", "").strip(),
            "scanner": g("pipeline", "scanner", "").strip(),
            "scanner_blocks": cp.getboolean("pipeline", "scanner_blocks", fallback=False),
            "registry": g("pipeline", "registry", "").strip(),
            "deploy": g("pipeline", "deploy", "").strip(),
        },
    }


def pairs(text):
    """kit.ini lines of `name = value` (one per line) as an ordered list of pairs."""
    out = []
    for line in text.splitlines():
        if "=" in line:
            k, v = (x.strip() for x in line.split("=", 1))
            if k and v:
                out.append((k, v))
    return out


def normalize(t):
    t = {k: bool(t.get(k)) for k in SWITCHES}
    if not t["libraries"]:
        t["remediated"] = False
    return t


def variant(t):
    t = normalize(t)
    return "-".join(f"{k[0]}{int(t[k])}" for k in SWITCHES)


def image_variant(t):
    """Local images don't depend on the Actions switch."""
    t = normalize(t)
    return "-".join(f"{k[0]}{int(t[k])}" for k in SWITCHES[:3])


BASELINE = {k: False for k in SWITCHES}


# --- base images -----------------------------------------------------------

def images(cfg, t):
    if t["containers"]:
        r = cfg["registry"]
        return {"py_build": f"{r}/python:latest-dev", "py_run": f"{r}/python:latest",
                "mvn": f"{r}/maven:latest-dev", "jre": f"{r}/jre:latest"}
    return {"py_build": "python:3.12", "py_run": "python:3.12",
            "mvn": "maven:3.9-eclipse-temurin-21", "jre": "eclipse-temurin:21-jre"}


HUB = "https://hub.docker.com/_/{}"
DIRECTORY = "https://images.chainguard.dev/directory/image/{}/overview"
LIB_DOCS = "https://edu.chainguard.dev/chainguard/libraries/{}/overview/"


def image_source(cfg, ref):
    """Where a base image comes from, with a page the room can open."""
    name = ref.rsplit("/", 1)[-1].split(":")[0]
    if ref.startswith(cfg["registry"] + "/"):
        return {"ref": ref, "source": "Chainguard Containers", "url": DIRECTORY.format(name)}
    return {"ref": ref, "source": "Docker Hub", "url": HUB.format(name)}


def supply(cfg, t):
    """Per service: the base images it is built from and where its libraries come from."""
    t = normalize(t)
    im = images(cfg, t)
    java = ({"source": "Chainguard Libraries for Java", "where": [f"{CG_HOST}/java/"], "url": LIB_DOCS.format("java")}
            if t["libraries"] else
            {"source": "Maven Central", "where": ["repo.maven.apache.org/maven2"], "url": "https://central.sonatype.com/"})
    py = ({"source": "Chainguard Libraries for Python", "where": [f"{CG_HOST}/python/simple/"], "url": LIB_DOCS.format("python")}
          if t["libraries"] else
          {"source": "PyPI", "where": ["pypi.org/simple/"], "url": "https://pypi.org/"})
    remediated = []
    if t["remediated"]:
        java["where"].append(f"{CG_HOST}/java-remediated/")
        py["where"].append(f"{CG_HOST}/python-remediated/simple/")
        remediated = [f"spring-boot-starter-parent {cfg['spring_boot_remediated']}"]
        remediated += [f"{k} {v}" for k, v in cfg["remediated_properties"]]
        remediated += [f"{ga.split(':', 1)[1]} {v}" for ga, v in cfg["remediated_pins"]]
    py_images = ([("build", im["py_build"]), ("runtime", im["py_run"])] if t["containers"]
                 else [("base", im["py_run"])])
    return {
        "payments-api": {"images": [{"stage": s, **image_source(cfg, r)} for s, r in
                                    [("build", im["mvn"]), ("runtime", im["jre"])]],
                         "libraries": java, "remediated": remediated},
        "fraud-scoring": {"images": [{"stage": s, **image_source(cfg, r)} for s, r in py_images],
                          "libraries": py,
                          # pip chooses these itself: any pinned version python-remediated has a build of
                          "remediated": ["pip takes a remediated build of a pinned version where one exists (version ends +cgr.N)"]
                          if t["remediated"] else []},
    }


SECRETS = ("--mount=type=secret,id=cg_user,env=CG_USER \\\n"
           "    --mount=type=secret,id=cg_pass,env=CG_PASS \\\n    ")


# --- fraud-scoring ---------------------------------------------------------

def pip_install(t):
    if not t["libraries"]:
        return "RUN pip install --no-cache-dir -r requirements.txt\n"
    extra = (f" \\\n      --extra-index-url https://{CG_HOST}/python-remediated/simple/"
             if t["remediated"] else "")
    return ("# Pull-token usernames contain \"/\", so pass them through a throwaway netrc\n"
            "# rather than the index URL. It never reaches an image layer.\n"
            "RUN " + SECRETS +
            f"printf 'machine {CG_HOST} login %s password %s\\n' \"$CG_USER\" \"$CG_PASS\" > /tmp/netrc && \\\n"
            "    NETRC=/tmp/netrc pip install --no-cache-dir \\\n"
            f"      --index-url https://{CG_HOST}/python/simple/{extra} -r requirements.txt; \\\n"
            "    status=$?; rm -f /tmp/netrc; exit $status\n")


def fraud_dockerfile(cfg, t):
    im = images(cfg, t)
    head = "# syntax=docker/dockerfile:1\n" if t["libraries"] else ""
    src = ("packages straight from PyPI" if not t["libraries"] else
           "packages through the Chainguard Repository" +
           (", remediated builds first" if t["remediated"] else ""))
    if not t["containers"]:
        if not t["libraries"]:
            # Exactly today's file.
            return ("# Today: full Debian-based image from Docker Hub, packages straight from PyPI.\n"
                    "FROM python:3.12\nWORKDIR /app\nCOPY requirements.txt .\n"
                    "RUN pip install --no-cache-dir -r requirements.txt\n"
                    "COPY app.py .\nEXPOSE 8000\n"
                    'CMD ["gunicorn", "--bind", "0.0.0.0:8000", "app:app"]\n')
        return (head + f"# Docker Hub base image; {src}.\n"
                f"FROM {im['py_run']}\nWORKDIR /app\nCOPY requirements.txt .\n" + pip_install(t) +
                "COPY app.py .\nEXPOSE 8000\n"
                'CMD ["gunicorn", "--bind", "0.0.0.0:8000", "app:app"]\n')
    return (head +
            f"# Chainguard Containers: the runtime has no shell or package manager; {src}.\n"
            f"FROM {im['py_build']} AS build\nWORKDIR /app\nRUN python -m venv venv\n"
            'ENV PATH="/app/venv/bin:$PATH"\nCOPY requirements.txt .\n' + pip_install(t) +
            f"\nFROM {im['py_run']}\nWORKDIR /app\nCOPY --from=build /app/venv /app/venv\n"
            'COPY app.py .\nENV PATH="/app/venv/bin:$PATH"\nEXPOSE 8000\n'
            'ENTRYPOINT ["gunicorn", "--bind", "0.0.0.0:8000", "app:app"]\n')


# --- payments-api ----------------------------------------------------------

def payments_dockerfile(cfg, t):
    im = images(cfg, t)
    if not t["containers"] and not t["libraries"]:
        return ("# Today: community images from Docker Hub, dependencies straight from Maven Central.\n"
                "FROM maven:3.9-eclipse-temurin-21 AS build\nWORKDIR /src\nCOPY pom.xml .\n"
                "RUN mvn -B -q dependency:go-offline\nCOPY src ./src\n"
                "RUN mvn -B -q package -DskipTests\n\nFROM eclipse-temurin:21-jre\nWORKDIR /app\n"
                "COPY --from=build /src/target/payments-api.jar /app/app.jar\nEXPOSE 8080\n"
                'ENTRYPOINT ["java", "-jar", "/app/app.jar"]\n')
    head = "# syntax=docker/dockerfile:1\n" if t["libraries"] else ""
    what = []
    what.append("Chainguard Containers" if t["containers"] else "Docker Hub base images")
    what.append("Maven dependencies through the Chainguard Repository" if t["libraries"]
                else "dependencies from Maven Central")
    mvn = "mvn -B -q -s settings.xml" if t["libraries"] else "mvn -B -q"
    sec = SECRETS if t["libraries"] else ""
    copy = "COPY settings.xml pom.xml ./\n" if t["libraries"] else "COPY pom.xml .\n"
    user = "USER root\n" if t["containers"] else ""
    return (head + f"# {'; '.join(what)}.\n"
            f"FROM {im['mvn']} AS build\n{user}WORKDIR /src\n{copy}"
            f"RUN {sec}{mvn} dependency:go-offline\nCOPY src ./src\n"
            f"RUN {sec}{mvn} package -DskipTests\n\nFROM {im['jre']}\nWORKDIR /app\n"
            "COPY --from=build /src/target/payments-api.jar /app/app.jar\nEXPOSE 8080\n"
            'ENTRYPOINT ["java", "-jar", "/app/app.jar"]\n')


def settings_xml(t):
    if not t["libraries"]:
        return None
    server = ("    <server>\n      <id>{id}</id>\n      <username>${{env.CG_USER}}</username>\n"
              "      <password>${{env.CG_PASS}}</password>\n    </server>\n")
    servers = server.format(id="chainguard") + (server.format(id="chainguard-remediated") if t["remediated"] else "")
    mirror_of = "*,!chainguard-remediated" if t["remediated"] else "*"
    profile = ""
    if t["remediated"]:
        profile = (
            "  <!-- Remediated builds (version suffix -0.cgr.N) resolve from their own\n"
            "       repository first; everything else from the Chainguard Repository. -->\n"
            "  <profiles>\n    <profile>\n      <id>chainguard-remediated</id>\n"
            "      <repositories>\n        <repository>\n          <id>chainguard-remediated</id>\n"
            f"          <url>https://{CG_HOST}/java-remediated/</url>\n"
            "          <releases><enabled>true</enabled></releases>\n"
            "          <snapshots><enabled>false</enabled></snapshots>\n"
            "        </repository>\n      </repositories>\n"
            "      <pluginRepositories>\n        <pluginRepository>\n          <id>chainguard-remediated</id>\n"
            f"          <url>https://{CG_HOST}/java-remediated/</url>\n"
            "          <releases><enabled>true</enabled></releases>\n"
            "          <snapshots><enabled>false</enabled></snapshots>\n"
            "        </pluginRepository>\n      </pluginRepositories>\n    </profile>\n  </profiles>\n"
            "  <activeProfiles>\n    <activeProfile>chainguard-remediated</activeProfile>\n  </activeProfiles>\n")
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            "<!-- Every artifact, including plugins, resolves through the Chainguard\n"
            "     Repository. In production this URL is usually set on the Artifactory or\n"
            "     Nexus remote instead, and developers change nothing. -->\n"
            '<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0">\n'
            f"  <servers>\n{servers}  </servers>\n"
            "  <mirrors>\n    <mirror>\n      <id>chainguard</id>\n"
            "      <name>Chainguard Libraries for Java</name>\n"
            f"      <url>https://{CG_HOST}/java/</url>\n"
            f"      <mirrorOf>{mirror_of}</mirrorOf>\n    </mirror>\n  </mirrors>\n"
            f"{profile}</settings>\n")


def pom_xml(cfg, t, base):
    if not t["remediated"]:
        return base
    sb, rem = cfg["spring_boot"], cfg["spring_boot_remediated"]
    out = base.replace(f"<version>{sb}</version>\n    <relativePath/>",
                       f"<version>{rem}</version>\n    <relativePath/>", 1)
    # The remediated parent fixes Spring Boot's own modules. The libraries it
    # manages (Tomcat, Jackson, ...) keep their upstream versions unless the pom
    # names a remediated build on the same release line (kit.ini): Boot's version
    # properties where Boot has one, a dependencyManagement entry where it doesn't.
    props = "".join(f"    <{k}>{v}</{k}>\n" for k, v in cfg["remediated_properties"])
    if props:
        out = out.replace("  </properties>\n",
                          "    <!-- Remediated builds on the same release lines, from java-remediated -->\n"
                          f"{props}  </properties>\n", 1)
    pins = ""
    for ga, v in cfg["remediated_pins"]:
        g, a = ga.split(":", 1)
        pins += (f"      <dependency>\n        <groupId>{g}</groupId>\n        <artifactId>{a}</artifactId>\n"
                 f"        <version>{v}</version>\n      </dependency>\n")
    if pins:
        out = out.replace("  <dependencies>\n",
                          "  <!-- No remediated BOM for these yet, so each build is named here. -->\n"
                          "  <dependencyManagement>\n    <dependencies>\n"
                          f"{pins}    </dependencies>\n  </dependencyManagement>\n\n  <dependencies>\n", 1)
    return out


# --- CI ----------------------------------------------------------------------

USES = re.compile(r"^(\s*(?:-\s*)?uses:\s*)([\w.-]+)/([\w.-]+)@(\S+)", re.M)


def hardened(owner, repo):
    return f"chainguard-actions/{owner}-{repo}"


# The commit each hardened tag points at, checked with `git ls-remote` on 2026-12-19. The switch
# writes the same lines the Chainguard App does in pull request #4: `@<sha> # <tag>`. Chainguard
# re-hardened setup-python v7.1.0 on 2026-12-10, so that pin is one commit newer than PR #4's.
# A tag missing here keeps its tag; add it from
# `git ls-remote https://github.com/chainguard-actions/<repo> <tag>`.
PINS = {
    ("chainguard-actions/actions-checkout", "v7.0.1"): "37298d8de412b35988dd165ffae45f45b329d365",
    ("chainguard-actions/tj-actions-changed-files", "v47"): "cc1745b4c344f0a4253aa4ef775dd4f17858e1ba",
    ("chainguard-actions/actions-setup-java", "v6.3.0"): "85062aee0f74838a204ba15f5ffcf69e60651582",
    ("chainguard-actions/actions-setup-python", "v7.1.0"): "0da0320881f1ca4ae313c5c241535edf62047a40",
    ("chainguard-actions/docker-login-action", "v4.8.0"): "e866ef65062739486ea6d830a9cd5957df29abea",
    ("chainguard-actions/docker-build-push-action", "v7.4.0"): "7a9792a1d0d1c43df643ef18b1f3a4a495833b23",
    ("chainguard-actions/aquasecurity-trivy-action", "v0.36.0"): "48605fdca0f5553f0ddedf3301fce2681397ff3d",
}


def pinned(m):
    repo, tag = hardened(m.group(2), m.group(3)), m.group(4)
    sha = PINS.get((repo, tag))
    return f"{m.group(1)}{repo}@{sha} # {tag}" if sha else f"{m.group(1)}{repo}@{tag}"


def ci_yml(t, base):
    out = base
    if t["actions"]:
        out = USES.sub(pinned, out)
        out = out.replace(
            "# Today: every step is a community action. Each one runs with this job's\n"
            "# GITHUB_TOKEN and registry credentials, and its tag can be moved upstream.\n",
            "# With Chainguard Actions: the same steps with the same inputs. Only the\n"
            "# `uses:` lines changed, each to a hardened copy pinned to one commit, which\n"
            "# Chainguard re-verifies whenever the upstream action changes.\n", 1)
    if t["libraries"]:
        out = out.replace(
            "      - run: mvn -B -f payments-api/pom.xml verify\n",
            "      - run: mvn -B -s payments-api/settings.xml -f payments-api/pom.xml verify\n"
            "        env:\n"
            "          CG_USER: ${{ secrets.CHAINGUARD_JAVA_IDENTITY_ID }}\n"
            "          CG_PASS: ${{ secrets.CHAINGUARD_JAVA_TOKEN }}\n", 1)
        extra = (f" --extra-index-url https://{CG_HOST}/python-remediated/simple/" if t["remediated"] else "")
        out = out.replace(
            "          pip install -r fraud-scoring/requirements.txt\n",
            f"          printf 'machine {CG_HOST} login %s password %s\\n' \"$CG_USER\" \"$CG_PASS\" > \"$RUNNER_TEMP/netrc\"\n"
            f"          NETRC=\"$RUNNER_TEMP/netrc\" pip install --index-url https://{CG_HOST}/python/simple/{extra} -r fraud-scoring/requirements.txt\n"
            "          rm -f \"$RUNNER_TEMP/netrc\"\n", 1)
        out = out.replace(
            "          python -m py_compile fraud-scoring/app.py\n",
            "          python -m py_compile fraud-scoring/app.py\n"
            "        env:\n"
            "          CG_USER: ${{ secrets.CHAINGUARD_PYTHON_IDENTITY_ID }}\n"
            "          CG_PASS: ${{ secrets.CHAINGUARD_PYTHON_TOKEN }}\n", 1)
        for svc, eco in (("payments-api", "JAVA"), ("fraud-scoring", "PYTHON")):
            out = out.replace(
                f"          context: {svc}\n",
                f"          context: {svc}\n"
                "          secrets: |\n"
                f"            cg_user=${{{{ secrets.CHAINGUARD_{eco}_IDENTITY_ID }}}}\n"
                f"            cg_pass=${{{{ secrets.CHAINGUARD_{eco}_TOKEN }}}}\n", 1)
    return out


ACTIONS_YAML = '# Turns on the Chainguard App (Guardener) for this repository: it comments on\n# pull requests that add upstream actions, and opens migration pull requests.\n# Put this in the org-level .github repository to cover every repository.\nenabled: true\nmigrate:\n  enabled: true\n'


# --- the whole picture -------------------------------------------------------

def read(rel):
    with open(os.path.join(ROOT, rel)) as f:
        return f.read()


def read_optional(rel):
    return read(rel) if os.path.exists(os.path.join(ROOT, rel)) else None


def files(cfg, t):
    """Every generated path and its content for these switches. None = file absent."""
    t = normalize(t)
    return {
        "payments-api/Dockerfile": payments_dockerfile(cfg, t),
        "payments-api/settings.xml": settings_xml(t),
        "payments-api/pom.xml": pom_xml(cfg, t, read("payments-api/pom.xml")),
        "fraud-scoring/Dockerfile": fraud_dockerfile(cfg, t),
        ".github/workflows/ci.yml": ci_yml(t, read(".github/workflows/ci.yml")),
        # The repo may already opt in to the Chainguard App; the switch then changes only `uses:` lines.
        ".chainguard/actions.yaml": ACTIONS_YAML if t["actions"] else read_optional(".chainguard/actions.yaml"),
    }


def diffs(cfg, t):
    base, cur = files(cfg, BASELINE), files(cfg, t)
    out = {}
    for path in cur:
        a, b = base[path], cur[path]
        if a == b:
            continue
        out[path] = "".join(difflib.unified_diff(
            (a or "").splitlines(True), (b or "").splitlines(True),
            fromfile=f"today/{path}" if a is not None else "/dev/null",
            tofile=f"chainguard/{path}" if b is not None else "/dev/null", n=2))
    return out


def write_tree(cfg, t, dest, services=SERVICES, include_repo=False):
    """Write a buildable copy: each service directory, with generated files on top."""
    import shutil
    if include_repo:
        raise ValueError("use git for the full repository")
    for svc in services:
        src, dst = os.path.join(ROOT, svc), os.path.join(dest, svc)
        if os.path.exists(dst):
            shutil.rmtree(dst)
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("target", "__pycache__", ".DS_Store"))
    for path, content in files(cfg, t).items():
        top = path.split("/")[0]
        if top not in services:
            continue
        full = os.path.join(dest, path)
        if content is None:
            if os.path.exists(full):
                os.remove(full)
        else:
            with open(full, "w") as f:
                f.write(content)


def apply_to_checkout(cfg, t, checkout):
    """Overwrite generated files in a git checkout (used for CI branches)."""
    for path, content in files(cfg, t).items():
        full = os.path.join(checkout, path)
        if content is None:
            if os.path.exists(full):
                os.remove(full)
            continue
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(content)


if __name__ == "__main__":
    # Self-check: with every switch off, the output must equal the files on disk.
    cfg = load_config()
    bad = [p for p, c in files(cfg, BASELINE).items()
           if c is not None and os.path.exists(os.path.join(ROOT, p)) and read(p) != c]
    print("baseline matches today's files" if not bad else f"baseline differs: {bad}")
