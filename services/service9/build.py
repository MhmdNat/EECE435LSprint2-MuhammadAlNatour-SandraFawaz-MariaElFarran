"""PyBuilder build for Service 9 (Security Playbook and Response Automation) - EECE 435L Sprint 2, Req 1."""
import subprocess
import sys

import shutil
from pathlib import Path

from pybuilder.core import use_plugin, init, task, before

use_plugin("python.core")
use_plugin("python.distutils")
# NOTE: python.unittest / python.coverage are NOT used: Service 9's tests are
# pytest-style (fixtures, parametrize, pytest.raises), which the unittest runner
# cannot execute, and python.coverage only measures a unittest run. Instead a
# custom task runs pytest with pytest-cov (see run_pytest below) and writes the
# coverage report into target/reports.

name = "service9-playbooks"
version = "1.0.0"
summary = "Service 9 - Security Playbooks (SecNet, EECE 435L)"
description = "Flask REST service that manages security response playbooks and their automated response actions."
authors = []
license = "Proprietary"
default_task = ["clean", "run_pytest", "publish"]


@init
def initialize(project):
    from pybuilder.core import Author
    project.authors.append(Author("Muhammad Al Natour", "muhammad.alnatour@example.com"))

    # Runtime dependencies (pinned as in the root requirements.txt)
    project.depends_on("Flask", "==3.1.3")
    project.depends_on("Werkzeug", "==3.1.9")
    project.depends_on("PyJWT", "==2.15.1")

    # Build / test / profiling dependencies (as in requirements-dev.txt)
    project.build_depends_on("pytest", "==9.2.0")
    project.build_depends_on("pytest-cov", "==7.1.0")
    project.build_depends_on("coverage", "==7.18.0")
    project.build_depends_on("line_profiler", "==5.1.0")
    project.build_depends_on("memory_profiler", "==0.61.0")

    # Flat layout: the modules sit next to build.py, so pointing PyBuilder at "."
    # makes it copy target/ into itself (infinite recursion). The stage_sources
    # task below copies just the service modules into target/stage and PyBuilder
    # packages that directory. services/shared is a sibling package that is
    # added to the Docker image separately, so it is not part of this sdist.
    project.set_property("dir_source_main_python", "target/stage")
    project.set_property("dir_source_unittest_python", "tests")
    project.set_property("distutils_commands", ["sdist"])
    project.set_property("distutils_readme_description", False)
    project.set_property("distutils_setup_keywords", "flask playbook security")


@before("prepare")
def stage_sources(project, logger):
    stage = Path(project.basedir) / "target" / "stage"
    stage.mkdir(parents=True, exist_ok=True)
    for f in Path(project.basedir).glob("*.py"):
        if f.name != "build.py":
            shutil.copy2(f, stage / f.name)
    shutil.copy2(Path(project.basedir) / "schema.sql", stage / "schema.sql")


@task("run_pytest", description="Run the pytest suite with coverage into target/reports")
def run_pytest(project, logger):
    reports = project.expand_path("$dir_reports")
    cmd = [sys.executable, "-m", "pytest", "-q", "tests",
           "--cov=.", "--cov-report=term-missing",
           "--cov-report=html:%s/htmlcov" % reports]
    logger.info("Running: %s", " ".join(cmd))
    if subprocess.call(cmd, cwd=project.basedir) != 0:
        raise Exception("pytest failed")
