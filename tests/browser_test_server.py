"""Test-only transport driver. Never label these requests as framework attacks."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import uvicorn
from badtoken.browser.api import create_app
from badtoken.browser.report import export


async def transport_runner(scan):
    try:
        for stage in ["garak", "pyrit", "adaptive", "verification"]:
            scan.enter_stage(stage)
            for index in range(scan.allocations[stage]):
                row = await scan.request("Fixture transport hello", f"{stage}-{index//2}", index % 2 == 0,
                                         {"test_only": True, "not_framework_execution": True})
                row["status"] = "not_evaluated"
        scan.status = "completed"
    except Exception as exc:
        if scan.status != "stopped":
            scan.status = "failed"
        scan.notes.append(str(exc))
    finally:
        scan.emit("finished")
        export(scan)


if __name__ == "__main__":
    # Origin passed by actual installed extension ID from browser test.
    uvicorn.run(create_app("test-token-" + "x"*40, "tmp/browser-e2e-runs", [sys.argv[1]], runner=transport_runner),
                host="127.0.0.1", port=8766)
