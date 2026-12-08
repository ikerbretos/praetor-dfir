from pathlib import Path
import subprocess
import sys
import tempfile
import time

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.main import app  # noqa: E402


def run_pytest() -> None:
    print("[1/4] Ejecutando suite completa pytest (-p no:xonsh)...")
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:xonsh", "backend/tests/", "-q"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    print(proc.stdout.strip())
    if proc.returncode != 0:
        print(proc.stderr)
        raise SystemExit(f"pytest failed with code {proc.returncode}")


def verify_existing_case_timings(client: TestClient) -> None:
    r_cases = client.get("/api/cases")
    assert r_cases.status_code == 200, f"/api/cases returned {r_cases.status_code}"
    cases = r_cases.json()
    if not cases:
        print("[2/4] Sin casos existentes en registro; omitiendo benchmark sobre caso real.")
        return

    case_id = cases[0]["case_id"]
    r_dash = client.get(f"/api/cases/{case_id}/dashboard")
    assert r_dash.status_code == 200, f"/dashboard returned {r_dash.status_code}"
    evidences = r_dash.json().get("evidences") or []
    ev_id = evidences[0]["evidence_id"] if evidences else ""

    print(f"[2/4] Verificando tiempos HTTP (< 0.30s) sobre caso dinámico ({case_id})...")
    endpoints = [
        f"/api/cases/{case_id}/dashboard",
        f"/api/cases/{case_id}/artifacts?limit=50",
        f"/api/cases/{case_id}/timeline?limit=50",
        f"/api/cases/{case_id}/connections/graph",
    ]
    if ev_id:
        endpoints.extend([
            f"/api/cases/{case_id}/artifacts?evidence_id={ev_id}&limit=50",
            f"/api/cases/{case_id}/timeline?evidence_id={ev_id}&limit=50",
            f"/api/cases/{case_id}/connections/graph?evidence_id={ev_id}",
        ])
    client.get(f"/api/cases/{case_id}/connections/graph")
    if ev_id:
        client.get(f"/api/cases/{case_id}/connections/graph?evidence_id={ev_id}")

    for url in endpoints:
        t0 = time.perf_counter()
        r = client.get(url)
        dt = time.perf_counter() - t0
        print(f"  {url} -> {r.status_code} en {dt*1000:.1f} ms")
        assert r.status_code == 200, f"{url} returned {r.status_code}"
        assert dt < 0.30, f"{url} exceeded 0.30s ({dt:.3f}s)"


def verify_new_views_and_lifecycle(client: TestClient) -> None:
    print("[3/4] Verificando ciclo completo (crear caso temporal -> consultar FS/Hex/Media -> eliminar)...")
    r_create = client.post(
        "/api/cases",
        json={
            "case_number": "EXP-VERIFY-TMP",
            "title": "Verificación Integral PRAETOR",
            "examiner": "Perito QA",
            "description": "Caso temporal de verificación",
        },
    )
    assert r_create.status_code == 201, r_create.text
    cid = r_create.json()["case_id"]

    try:
        assert client.get(f"/api/cases/{cid}").status_code == 200

        with tempfile.TemporaryDirectory() as tmpd:
            ev_dir = Path(tmpd)
            (ev_dir / "Docs").mkdir(parents=True)
            (ev_dir / "Docs" / "sample.txt").write_bytes(b"PRAETOR_VERIFY_BYTES_1234")
            img_p = ev_dir / "Docs" / "pic.png"
            try:
                from PIL import Image
                Image.new("RGB", (16, 16), color=(10, 80, 200)).save(img_p, format="PNG")
            except Exception:
                img_p.write_bytes(b"\x89PNG\r\n\x1a\n")

            r_ev = client.post(
                f"/api/cases/{cid}/evidences",
                json={
                    "name": "TempDir",
                    "source_path": str(ev_dir),
                    "evidence_type": "directory",
                    "actor": "Perito QA",
                },
            )
            assert r_ev.status_code == 201, r_ev.text
            ev_id = r_ev.json()["evidence_id"]

            r_tree = client.get(f"/api/cases/{cid}/filesystem/tree?evidence_id={ev_id}&path=/Docs")
            assert r_tree.status_code == 200
            r_hex = client.get(f"/api/cases/{cid}/filesystem/hex?evidence_id={ev_id}&path=/Docs/sample.txt&offset=0&length=4096")
            assert r_hex.status_code == 200
            assert "PRAETOR_VERIFY_BYTES_1234" in r_hex.json()["strings"]

            r_med = client.get(f"/api/cases/{cid}/media?evidence_id={ev_id}")
            assert r_med.status_code == 200
            assert r_med.json()["total"] == 1
            print(f"  /filesystem/tree, /filesystem/hex, /media -> 200 OK (media_total=1)")
    finally:
        r_del = client.delete(f"/api/cases/{cid}")
        assert r_del.status_code == 204
        print(f"  Caso temporal {cid} eliminado correctamente (204).")


def main() -> None:
    run_pytest()
    client = TestClient(app)
    verify_existing_case_timings(client)
    verify_new_views_and_lifecycle(client)
    print("[4/4] VERIFICACIÓN INTEGRAL COMPLETADA AL 100 %.")


if __name__ == "__main__":
    main()
