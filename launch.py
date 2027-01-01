"""Prepare local embedded SSH dependencies, then launch the loopback wizard."""
import os,sys,subprocess
from pathlib import Path

def dependencies():
    root=Path(__file__).resolve().parent
    runtime=root/".runtime"
    if runtime.exists() and (runtime.is_symlink() or not runtime.is_dir()):
        raise RuntimeError("助手组件目录异常")
    if runtime.is_dir():sys.path.insert(0,str(runtime))
    try:
        import paramiko,cryptography
        return
    except ImportError:pass
    print("首次启动：正在准备本机签名校验和内置 SSH 组件（无需系统 OpenSSH）…",flush=True)
    # First-run preparation occurs before users enter any login credentials.
    runtime.mkdir(mode=0o700,exist_ok=True)
    rc=subprocess.call([sys.executable,"-m","pip","install","--disable-pip-version-check",
                        "--target",str(runtime),"-r",str(root/"requirements-release.txt")])
    if rc:raise RuntimeError("依赖下载未完成；请检查网络或 Python pip，然后重新启动。")
    # Start a fresh interpreter with the installed dependency directory.
    env=dict(os.environ)
    old=env.get("PYTHONPATH");env["PYTHONPATH"]=str(runtime)+(os.pathsep+old if old else "")
    os.execve(sys.executable,[sys.executable,str(root/"wizard.py"),*sys.argv[1:]],env)

if __name__=="__main__":
    try:
        dependencies()
        from wizard import main
        main()
    except (OSError,RuntimeError) as e:
        print(str(e),file=sys.stderr);raise SystemExit(2)
