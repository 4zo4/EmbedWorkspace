#!/usr/bin/env python3
import glob
import importlib.metadata
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

def configure_x11_resources(project_root):
    """Append the Xresources merge string to the user's .bashrc file."""
    bashrc_path = os.path.expanduser("~/.bashrc")
    target_line = f"\nxrdb -merge {project_root}/tools/net/.Xresources\n"

    if os.path.exists(bashrc_path):
        with open(bashrc_path, "r") as f:
            content = f.readlines()
        if any("xrdb -merge" in line and "tools/net/.Xresources" in line for line in content):
            print("[✓ Skipping] '.bashrc' already contains Xresources initialization configuration")
            return

    with open(bashrc_path, "a") as f:
        f.write(f"{target_line}")
    print("[✓ Success] X11 startup rules appended to configuration profile")

    try:
        subprocess.run(["xrdb", "-merge", f"{project_root}/tools/net/.Xresources"], capture_output=True, check=True)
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

def uninstall_pip_package(package_name):
    """Uninstall a pip package if it is installed."""
    try:
        importlib.metadata.version(package_name)
    except importlib.metadata.PackageNotFoundError:
        print(f"[⚠️] Warning: Package '{package_name}' is not installed. Skipping.")
        return True

    print(f"[Workspace] Uninstalling pip package: {package_name}")

    try:
        subprocess.run([
            sys.executable, "-m", "pip", "uninstall", package_name, "-y",
            "--break-system-packages"
        ], check=True)
    except subprocess.CalledProcessError as e:
        print(f"[⚠️] Failed to run pip uninstall for {package_name}: {e}")
        return False

    user_local_bin = os.path.expanduser(os.path.join("~", ".local", "bin", package_name))

    if os.path.exists(user_local_bin):
        try:
            os.remove(user_local_bin)
        except OSError as e:
            print(f"[⚠️] Failed to remove system bin file {user_local_bin}: {e}")
            return False
    return True

def install_peakrdl_packages(project_root_dir):
    """Install PeakRDL packages."""
    try:
        importlib.metadata.version("peakrdl-cli")
        return True
    except importlib.metadata.PackageNotFoundError:
        pass
    custom_peakrdl_cheader = os.path.join(project_root_dir, "tools", "peakrdl")
    try:
        subprocess.run([sys.executable, "-m", "pip", "install", "peakrdl-cli",
                        "--break-system-packages", "--no-warn-script-location"],
                        check=True, stdout=subprocess.DEVNULL)
        subprocess.run([sys.executable, "-m", "pip", "install", custom_peakrdl_cheader,
                        "--break-system-packages", "--no-warn-script-location"], check=True)
        return True
    except subprocess.CalledProcessError as e:
        print(f"[⚠️] Failed to run pip install: {e}")
        return False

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

def uninstall_qemu_distro(repo_path):
    """Uninstall QEMU distro from the host."""
    build_dir = os.path.join(repo_path, "build")
    install_log = os.path.join(build_dir, "meson-logs", "install-log.txt")

    if os.path.exists(install_log):
        try:
            subprocess.run(["sudo", "ninja", "uninstall"], cwd=build_dir, check=True)
        except subprocess.CalledProcessError as e:
            print(f"[⚠️] Warning: QEMU ninja uninstaller failed: {e}")

    binaries = [
        "qemu-system-i386",
        "qemu-system-x86_64",
        "qemu-system-arm",
        "qemu-system-aarch64",
        "qemu-system-riscv32",
        "qemu-system-riscv64",
        "qemu-ga",
        "qemu-img",
        "qemu-io",
        "qemu-nbd",
        "qemu-storage-daemon",
        "qemu-edid",
        "qemu-pr-helper",
        "qemu-vmsr-helper"
    ]
    qemu_dirs = get_qemu_dirs()
    for dir in qemu_dirs:
        for item in binaries:
            if os.path.exists(os.path.join(dir, item)):
                try:
                    subprocess.run(["sudo", "rm", "-f", os.path.join(dir, item)], check=True)
                except subprocess.CalledProcessError:
                    pass
    files = [
        "/usr/libexec/qemu-bridge-helper",
        "/usr/include/qemu-plugin.h",
        "/usr/share/applications/qemu.desktop"
    ]

    for file in files:
        if os.path.exists(file):
            try:
                subprocess.run(["sudo", "rm", "-f", file], check=True)
            except subprocess.CalledProcessError:
                pass

    directories = [
        "/usr/share/qemu/firmware",
        "/usr/share/qemu/dtb",
        "/usr/share/qemu/keymaps",
        "/usr/share/qemu"
    ]

    for dir in directories:
        if os.path.exists(dir):
            try:
                subprocess.run(["sudo", "rm", "-rf", dir], check=True)
            except subprocess.CalledProcessError:
                pass

    icons = glob.glob("/usr/share/icons/hicolor/*/apps/qemu.*")
    for icon in icons:
        try:
            subprocess.run(["sudo", "rm", "-f", icon], check=True)
        except subprocess.CalledProcessError:
            pass
    print("[✓ Success] QEMU distro uninstalled from host system")

def uninstall_verilator_distro(repo_path):
    """Uninstall Verilator distro from the host."""
    build_dir = os.path.join(repo_path, "build")

    if os.path.exists(build_dir):
        install_manifest = os.path.join(build_dir, "install_manifest.txt")
        if os.path.exists(install_manifest):
            try:
                with open(install_manifest, "r") as f:
                    files = [line.strip() for line in f if line.strip()]
                if files:
                    subprocess.run(
                        ["sudo", "rm", "-f"] + files,
                        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                    )
            except subprocess.CalledProcessError as e:
                print(f"[⚠️] Warning: Verilator manifest uninstaller failed: {e}")
                try:
                    subprocess.run(
                        ["sudo", "ninja", "uninstall"],
                        cwd=build_dir, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                    )
                except subprocess.CalledProcessError as e:
                    print(f"[⚠️] Warning: Verilator ninja uninstaller failed: {e}")

    binaries = glob.glob("/usr/local/bin/verilator*")
    if binaries:
        try:
            subprocess.run(
                ["sudo", "rm", "-f"] + binaries,
                shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
        except subprocess.CalledProcessError:
            pass

    directories = [
        "/usr/local/include/fstcpp",
        "/usr/local/include/vltstd",
        "/usr/local/examples"
    ]
    for dir in directories:
        if os.path.exists(dir):
            try:
                subprocess.run(["sudo", "rm", "-rf", dir], check=True)
            except subprocess.CalledProcessError:
                pass

    files = [
        "/usr/local/verilator-config.cmake",
        "/usr/local/verilator-config-version.cmake",
    ]
    for file in files:
        if os.path.exists(file):
            try:
                subprocess.run(["sudo", "rm", "-f", file], check=True)
            except subprocess.CalledProcessError:
                pass

    includes = glob.glob("/usr/local/include/verilated*")
    if includes:
        try:
            subprocess.run(
                ["sudo", "rm", "-f"] + includes,
                shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
        except subprocess.CalledProcessError:
            pass

    print("[✓ Success] Verilator distro uninstalled from host system")

def remove_components(project_root_dir, target, blueprint, config_state):
    """ Remove installed components """
    remove_all = (target == "all")
    remove_repos = []
    remove_packages = []
    remove_scope_ids = []
    symlink_map = {
        "tfa": os.path.join(project_root_dir, "third_party", "bsp", "tf-a"),
        "freertos": os.path.join(project_root_dir, "third_party", "os", "freertos"),
        "peakrdl": os.path.join(project_root_dir, "tools", "peakrdl")
    }
    config_meta = config_state.get("meta", {})
    installed_repo_ids = config_meta.get("repos", []) + config_meta.get("selected_repos", [])
    installed_scope_ids = config_meta.get("selected_scopes", [])
    installed_repos = config_state.get("repos", [])
    blueprint_scopes = blueprint.get("scopes", [])

    if remove_all:
        remove_repos = installed_repos
        for scope in blueprint_scopes:
            if scope["id"] in installed_scope_ids:
                remove_packages.extend(scope.get("packages", []))
        remove_scope_ids = installed_scope_ids
    else:
        for scope in blueprint_scopes:
            if scope["id"] == target and scope["id"] in installed_scope_ids:
                remove_packages.extend(scope.get("packages", []))
                remove_scope_ids.append(target)

        for repo in installed_repos:
            repo_id = repo.get("id")
            if target == repo_id and repo_id in installed_repo_ids:
                remove_repos.append(repo)

    for repo in remove_repos:
        repo_id = repo.get("id")
        if repo_id == "qemu":
            rdir = Path(repo.get("rdir", ""))
            qemu_path = rdir / "qemu"
            uninstall_qemu_distro(str(qemu_path))
        if repo_id == "verilator":
            rdir = Path(repo.get("rdir", ""))
            verilator_path = rdir / "verilator"
            uninstall_verilator_distro(str(verilator_path))
        if repo_id == "peakrdl":
            uninstall_pip_package("peakrdl-cheader")
            uninstall_pip_package("peakrdl-cli")
        if symlink_path := symlink_map.get(repo_id):
            remove_symlink(symlink_path)

    if remove_packages:
        print(f"[Workspace] Purging system packages: {', '.join(remove_packages)}")
        try:
            subprocess.run(["sudo", "apt-get", "purge", "-y"] + remove_packages, check=True)
            subprocess.run(["sudo", "apt-get", "autoremove", "-y"], check=True)
        except subprocess.CalledProcessError as e:
            print(f"[⚠️] Error: Package purging: {e}")

    for repo in remove_repos:
        dir = repo.get("dir") or Path(repo["slug"]).name
        rdir = Path(repo.get("rdir"))
        repo_path = rdir / dir

        if repo_path.exists() and repo_path.is_dir():
            try:
                shutil.rmtree(repo_path)
            except Exception as e:
                print(f"[🗙 Error] Failed to remove {repo_path}: {e}")

    config_file_path = Path(".configs.json")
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
                config_state["packages"].remove(package)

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

def install_pipx_packages(pipx_specs):
    """Install pipx applications and inject any declared dependencies."""
    if not pipx_specs:
        return True

    if not shutil.which("pipx"):
        print("[⚠️] Error: 'pipx' not found. Ensure 'python3-pipx' is installed.")
        return False

    try:
        installed_out = subprocess.run(
            ["pipx", "list", "--short"],
            capture_output=True, text=True, check=True
        ).stdout
        installed_apps = {line.split()[0] for line in installed_out.splitlines() if line.strip()}

        for spec in pipx_specs:
            app_name = spec["name"]
            inject_pkgs = spec.get("inject", [])

            if app_name not in installed_apps:
                print(f"[+] Installing '{app_name}' via pipx...")
                subprocess.run(["pipx", "install", app_name], check=True)
            else:
                print(f"[✓ Skipping] pipx package '{app_name}' already installed")

            if inject_pkgs:
                print(f"[+] Ensuring injected packages for '{app_name}'...")
                subprocess.run(["pipx", "inject", app_name] + inject_pkgs, check=True)

        subprocess.run(["pipx", "ensurepath"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True

    except subprocess.CalledProcessError as e:
        print(f"[⚠️] Failed to install pipx packages: {e}")
        return False

def uninstall_pipx_packages(pipx_specs):
    """Uninstall pipx applications when removing a scope."""
    if not pipx_specs or not shutil.which("pipx"):
        return

    for spec in pipx_specs:
        app_name = spec["name"]
        print(f"[-] Uninstalling pipx package '{app_name}'...")
        subprocess.run(["pipx", "uninstall", app_name], check=False)
