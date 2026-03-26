from __future__ import annotations

from typing import List
import os
import shutil
import subprocess
import tempfile

from netscope_core.models import Device
from netscope_core.export.html_export import export_devices_html


def export_devices_pdf(devices: List[Device], path: str) -> None:
    wkhtml = shutil.which("wkhtmltopdf")
    if not wkhtml:
        raise RuntimeError(
            "wkhtmltopdf не найден. Установите его или выберите HTML/JSON/CSV."
        )

    with tempfile.TemporaryDirectory() as tmpdir:
        html_path = os.path.join(tmpdir, "report.html")
        export_devices_html(devices, html_path)
        cmd = [wkhtml, "--quiet", "--enable-local-file-access", html_path, path]
        try:
            subprocess.run(
                cmd,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        except subprocess.CalledProcessError as exc:
            details = (exc.stderr or exc.stdout or "").strip()
            if details:
                raise RuntimeError(details)
            raise RuntimeError("wkhtmltopdf завершился с ошибкой")
