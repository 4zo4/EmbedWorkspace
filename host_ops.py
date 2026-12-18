#!/usr/bin/env python3
from dataclasses import dataclass
import glob
import importlib.metadata
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

@dataclass(frozen=True)
class UninstallDistroSpecs:
    label: str
    manifest_path: str
    parse_manifest_files: bool = False
    use_ninja_uninstall: bool = True
    fallback_globs: tuple[str, ...] = ()
    fallback_dirs: tuple[str, ...] = ()

uninstallDistroSpecs: dict[str, UninstallDistroSpecs] = {
    "qemu": UninstallDistroSpecs(
        label="QEMU",
        manifest_path="meson-logs/install-log.txt",
        parse_manifest_files=False, # Meson install-log.txt has comments/symlinks; let ninja uninstall parse it
        use_ninja_uninstall=True,
        fallback_globs=(
            "/usr/bin/qemu-system-*", "/usr/local/bin/qemu-system-*",
            "/usr/bin/qemu-ga", "/usr/local/bin/qemu-ga",
            "/usr/bin/qemu-img", "/usr/local/bin/qemu-img",
            "/usr/bin/qemu-io", "/usr/local/bin/qemu-io",
            "/usr/bin/qemu-nbd", "/usr/local/bin/qemu-nbd",
            "/usr/bin/qemu-storage-daemon", "/usr/local/bin/qemu-storage-daemon",
            "/usr/bin/qemu-edid", "/usr/local/bin/qemu-edid",
            "/usr/bin/qemu-pr-helper", "/usr/local/bin/qemu-pr-helper",
            "/usr/bin/qemu-vmsr-helper", "/usr/local/bin/qemu-vmsr-helper",
            "/usr/libexec/qemu-bridge-helper",
            "/usr/include/qemu-plugin.h",
            "/usr/share/applications/qemu.desktop",
            "/usr/share/icons/hicolor/*/apps/qemu.*",
        ),
        fallback_dirs=("/usr/share/qemu",),
    ),
    "verilator": UninstallDistroSpecs(
        label="Verilator",
        manifest_path="install_manifest.txt",
        parse_manifest_files=True, # CMake install_manifest.txt is one plain file path per line
        use_ninja_uninstall=False,
        fallback_globs=(
            "/usr/local/bin/verilator*",
            "/usr/local/verilator-config*.cmake",
            "/usr/local/include/verilated*",
        ),
        fallback_dirs=(
            "/usr/local/include/fstcpp",
            "/usr/local/include/vltstd",
            "/usr/local/examples",
        ),
    ),
}

def uninstall_distro(repo_id: str, repo_path: str) -> None:
    """Uninstall a source-built tool via its build manifest, falling back to path sweeps."""
    spec = uninstallDistroSpecs.get(repo_id)
    if not spec:
        return

    build_dir = Path(repo_path) / "build"
    manifest = build_dir / spec.manifest_path
    clean_uninstall = False

    # Primary path: clean uninstall via build manifest + ninja
    if manifest.is_file():
        try:
            if spec.parse_manifest_files:
                files = [line.strip() for line in manifest.read_text().splitlines() if line.strip()]
                if files:
                    subprocess.run(
                        ["sudo", "rm", "-f", *files],
                        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                    )
            if spec.use_ninja_uninstall:
                subprocess.run(
                    ["sudo", "ninja", "uninstall"],
                    cwd=build_dir, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
            clean_uninstall = True
        except subprocess.CalledProcessError as e:
            print(f"[⚠️] Warning: {spec.label} manifest uninstaller failed ({e}); falling back to path sweep")

    # Fallback path: brute-force sweep for RPM / legacy / orphaned installs
    if not clean_uninstall:
        matched_files = [p for pattern in spec.fallback_globs for p in glob.glob(pattern) if os.path.exists(p)]
        if matched_files:
            subprocess.run(["sudo", "rm", "-f", *matched_files], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        existing_dirs = [d for d in spec.fallback_dirs if os.path.exists(d)]
        if existing_dirs:
            subprocess.run(["sudo", "rm", "-rf", *existing_dirs], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    print(f"[✓ Success] {spec.label} distro uninstalled from host system")

def configure_x11_resources():
    """Append the Xresources merge string to the user's .bashrc file."""
    bashrc_path = os.path.expanduser("~/.bashrc")
    xresources_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "net", ".Xresources")

    if not os.path.exists(xresources_path):
        print(f"[⚠️] Warning: .Xresources missing at: {xresources_path}")
        return

    target_line = f"\nxrdb -merge {xresources_path}\n"

    if os.path.exists(bashrc_path):
        with open(bashrc_path, "r") as f:
            content = f.readlines()
        if any("xrdb -merge" in line and xresources_path in line for line in content):
            print("[✓ Skipping] '.bashrc' already contains Xresources initialization configuration")
            return

    with open(bashrc_path, "a") as f:
        f.write(target_line)
    print("[✓ Success] X11 startup rules appended to configuration profile")

    try:
        subprocess.run(["xrdb", "-merge", xresources_path], capture_output=True, check=True)
    except subprocess.CalledProcessError:
        pass


def setup_kvm_permissions():
    """Setup KVM virtualization access"""

    if not os.path.exists("/dev/kvm"):
        print("[✓ Skipping] ⚠️ /dev/kvm device node not found. Cannot configure KVM group permissions.")
        return False

    kvm_node = "/dev/kvm"

    try:
        mode = os.stat(kvm_node).st_mode & 0o777
        if mode == 0o666:
            return True

        subprocess.run(["sudo", "chmod", "0666", kvm_node], check=True)
        print(f"[✓ Success] Configured 'kvm' access to all users")
        return True

    except subprocess.CalledProcessError as e:
        print(f"\033[91m[⚠️] Failed to configure KVM access permissions: {e}\033[0m")
        return False

def verify_symlink(project_root_dir, repo=None):
    """Generate the relative project directory symbolic link."""
    if repo:
        symlink = repo.get("symlink")
        if not symlink:
            return

        dir_name = repo.get("dir") or repo["slug"].split("/")[-1]
        target_path = os.path.join(repo["rdir"], dir_name)
        symlink_path = os.path.join(project_root_dir, symlink)
        label = f"{dir_name} -> {symlink}"

        os.makedirs(os.path.dirname(symlink_path), exist_ok=True)
        if os.path.islink(symlink_path):
            print(f"[✓ Skipping] Symbolic link for {label} already set")
        elif os.path.exists(target_path):
            print(f"[!] Setting up symbolic link for: {label}")
            os.symlink(target_path, symlink_path)
        else:
            print(f"[⚠️] Warning: Cannot generate symbolic link. Target directory missing at: {target_path}")

def remove_symlink(symlink_path):
    """Remove a symbolic link if it exists."""
    if os.path.islink(symlink_path):
        try:
            os.unlink(symlink_path)
            print(f"Removed symlink: {symlink_path}")
        except OSError as e:
            print(f"[⚠️] Error removing symlink {symlink_path}: {e}")
    elif os.path.exists(symlink_path):
        print(f"[⚠️] Warning: {symlink_path} is not a symbolic link. Skipping.")

def uninstall_pipx_packages(pipx_specs):
    """Uninstall pipx applications when removing a scope."""
    if not pipx_specs or not shutil.which("pipx"):
        return

    for spec in pipx_specs:
        app_name = spec["name"]
        print(f"[-] Uninstalling pipx package '{app_name}'...")
        subprocess.run(["pipx", "uninstall", app_name], check=False)

def get_qemu_system_x86_64_version():
    """Retrieve the installed qemu-system-x86_64 version."""
    try:
        qemu_ver = subprocess.run(
            ["qemu-system-x86_64", "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True
        )
        first_line = qemu_ver.stdout.splitlines()[0]
        version_match = re.search(r"version\s+([0-9]+\.[0-9]+\.[0-9]+)", first_line)

        return version_match.group(1) if version_match else None
    except (FileNotFoundError, subprocess.CalledProcessError):
        return None

def is_qemu_vfio_user_supported(tag=None):
    """Verify if the local qemu-system-x86_64 supports vfio-user-pci & mmio-user, and matches the required version tag."""
    if not shutil.which("qemu-system-x86_64"):
        print("[⚠️] qemu-system-x86_64 not found")
        return False
    try:
        qemu_device_help = subprocess.Popen(
            ["qemu-system-x86_64", "-device", "help"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True
        )

        stdout_stream, _ = qemu_device_help.communicate()

        if "mmio-user" not in stdout_stream:
            print("[⚠️] mmio-user not supported in qemu-system-x86_64")
            return False
        if "vfio-user-pci" not in stdout_stream:
            print("[⚠️] vfio-user-pci not supported in qemu-system-x86_64")
            return False

        if tag:
            qemu_ver = get_qemu_system_x86_64_version()
            if not qemu_ver:
                return False

            expected_ver = tag.lstrip('v')
            if qemu_ver != expected_ver:
                print(f"[⚠️] QEMU vfio-user-pci version mismatch! Expected: {expected_ver} | Found: {qemu_ver}")
            return qemu_ver == expected_ver

        return True
    except (FileNotFoundError, subprocess.CalledProcessError):
        return False

def get_qemu_dirs():
    """Scan the system paths and return a list of directories containing QEMU binaries."""
    qemu_dirs = []
    if os.path.exists("/usr/bin/qemu-system-x86_64"):
        qemu_dirs.append("/usr/bin")
    if os.path.exists("/usr/local/bin/qemu-system-x86_64"):
        qemu_dirs.append("/usr/local/bin")
    return qemu_dirs

def remove_components(project_root_dir, target, blueprint, config_state):
    """ Remove installed components """
    remove_all = (target == "all")
    remove_repos = []
    remove_packages = []
    remove_pipx_packages = []
    remove_scope_ids = []
    config_meta = config_state.get("meta", {})
    installed_repo_ids = config_meta.get("repos", []) + config_meta.get("selected_repos", [])
    installed_scope_ids = config_meta.get("selected_scopes", [])
    installed_ids = set(installed_repo_ids) | set(installed_scope_ids)
    installed_repos = config_state.get("repos", [])
    blueprint_scopes = blueprint.get("scopes", [])

    if remove_all:
        remove_repos = installed_repos
        for scope in blueprint_scopes:
            if scope["id"] in installed_ids:
                remove_packages.extend(scope.get("packages", []))
                remove_pipx_packages.extend(scope.get("pipx_packages", []))
        remove_scope_ids = list(installed_scope_ids)
    else:
        for scope in blueprint_scopes:
            if scope["id"] == target and scope["id"] in installed_ids:
                remove_packages.extend(scope.get("packages", []))
                remove_pipx_packages.extend(scope.get("pipx_packages", []))
                remove_scope_ids.append(target)

        for repo in installed_repos:
            repo_id = repo.get("id")
            if target == repo_id and repo_id in installed_repo_ids:
                remove_repos.append(repo)

    for repo in remove_repos:
        repo_id = repo.get("id")
        if repo_id in uninstallDistroSpecs:
            dir_name = repo.get("dir") or Path(repo["slug"]).name
            uninstall_distro(repo_id, str(Path(repo.get("rdir", "")) / dir_name))
        if symlink_path := repo.get("symlink"):
            remove_symlink(os.path.join(project_root_dir, symlink_path))

    if remove_packages:
        print(f"[Workspace] Purging system packages: {', '.join(remove_packages)}")
        try:
            subprocess.run(["sudo", "apt-get", "purge", "-y"] + remove_packages, check=True)
            subprocess.run(["sudo", "apt-get", "autoremove", "-y"], check=True)
        except subprocess.CalledProcessError as e:
            print(f"[⚠️] Error: Package purging: {e}")

    if remove_pipx_packages:
        uninstall_pipx_packages(remove_pipx_packages)

    for repo in remove_repos:
        dir = repo.get("dir") or Path(repo["slug"]).name
        rdir = Path(repo.get("rdir"))
        repo_path = rdir / dir

        if repo_path.exists() and repo_path.is_dir():
            try:
                shutil.rmtree(repo_path)
            except Exception as e:
                print(f"[🗙 Error] Failed to remove {repo_path}: {e}")

    config_file_path = Path(project_root_dir) / ".configs.json"
    if remove_all:
        try:
            config_file_path.unlink(missing_ok=True)
        except Exception:
            pass
    else:
        for scope in remove_scope_ids:
            if scope in config_meta.get("selected_scopes", []):
                config_state["meta"]["selected_scopes"].remove(scope)

        if "packages" in config_state:
            for package in remove_packages:
                if package in config_state["packages"]:
                    config_state["packages"].remove(package)

        remove_pipx_names = {pkg["name"] for pkg in remove_pipx_packages}
        if "pipx_packages" in config_state:
            config_state["pipx_packages"] = [
                pkg for pkg in config_state["pipx_packages"] if pkg.get("name") not in remove_pipx_names
            ]

        for repo in remove_repos:
            repo_id = repo.get("id")
            if repo_id in config_meta.get("repos", []):
                config_state["meta"]["repos"].remove(repo_id)
            if repo_id in config_meta.get("selected_repos", []):
                config_state["meta"]["selected_repos"].remove(repo_id)
            if repo in config_state["repos"]:
                config_state["repos"].remove(repo)
        try:
            config_file_path.write_text(json.dumps(config_state, indent=2))
        except Exception as e:
            print(f"[🗙 Error] Failed to update '.configs.json': {e}")

    if target == "all":
        print("[✓ Success] Workspace reset. '.configs.json' purged")
    else:
        print(f"[✓ Success] '{target}' removed from host system")

def install_pipx_packages(pipx_specs, resolved_dirs=None):
    """Install pipx applications and inject PyPI, git, or editable local directory dependencies."""
    if not pipx_specs:
        return True

    if not shutil.which("pipx"):
        print("[⚠️] Error: 'pipx' not found. Ensure 'pipx' is installed.")
        return False

    dir_vars = {f"{k}_dir": v for k, v in (resolved_dirs or {}).items()}

    try:
        installed_out = subprocess.run(
            ["pipx", "list", "--short"],
            capture_output=True, text=True, check=True
        ).stdout
        installed_apps = {line.split()[0] for line in installed_out.splitlines() if line.strip()}

        for spec in pipx_specs:
            app_name = spec["name"]
            injects = spec.get("inject", [])

            if app_name not in installed_apps:
                print(f"[+] Installing '{app_name}' via pipx...")
                subprocess.run(["pipx", "install", app_name], check=True)
            else:
                print(f"[✓ Skipping] pipx package '{app_name}' already installed")

            if injects:
                inject_args = []
                for item in injects:
                    resolved_item = item.format(**dir_vars) if dir_vars else item
                    if os.path.isdir(resolved_item):
                        inject_args.extend(["--editable", resolved_item])
                    else:
                        inject_args.append(resolved_item)

                print(f"[+] Ensuring injected packages for '{app_name}'...")
                subprocess.run(["pipx", "inject", app_name] + inject_args, check=True)

        subprocess.run(["pipx", "ensurepath"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True

    except subprocess.CalledProcessError as e:
        print(f"[⚠️] Failed to install pipx packages: {e}")
        return False
