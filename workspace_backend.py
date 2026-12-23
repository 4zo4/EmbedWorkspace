#!/usr/bin/env python3
#
# Copyright (c) 2026, Purple
# This file is licensed under the MIT License.
#
import argparse
import glob
import importlib.metadata
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from host_ops import (
    configure_x11_resources,
    setup_kvm_permissions,
    get_qemu_system_x86_64_version,
    is_qemu_vfio_user_supported,
    get_qemu_dirs,
    uninstall_distro,
    verify_symlink,
    remove_components,
    install_pipx_packages
)
from git_ops import (
    check_upstream_update,
    align_repo_state
)
from net.vfio_user_pkt_sniffer import (
    configure_kernel_headers_for_vfio_user_pkt_sniffer,
    configure_vfio_user_pkt_sniffer_sudo_exemption,
    configure_vfio_user_dissector,
    configure_wireshark_permissions
)

def format_repo_info(repo):
    """Helper to generate bracketed repo info: (version x, branch y)."""
    repo_info = []

    if repo.get("tag"):
        repo_info.append(f"version {repo['tag']}")
    if repo.get("branch"):
        repo_info.append(f"branch {repo['branch']}")

    return f" ({', '.join(repo_info)})" if repo_info else ""

def print_workspace_manifest(blueprint):
    """Parse and print the structural components declared in the blueprint."""
    print("This utility checks and aligns the following components:")

    repos = blueprint.get("base_requirements", {}).get("repos", [])
    if repos:
        print("[📦 Mandatory Repositories]:")
        for repo in repos:
            dir = repo.get("dir") or repo["slug"].split("/")[-1]
            version_info = f" version: {repo['tag']}" if repo.get("tag") else ""
            branch_info = f" branch: {repo['branch']}" if repo.get("branch") else ""
            repo_info = format_repo_info(repo)
            print(f"  • {dir} -> {repo['slug']}{repo_info}")

    scopes = blueprint.get("scopes", [])
    if scopes:
        print("[🌲 Optional Scopes & Features]:")
        for scope in scopes:
            print(f"  • {scope['name']} ({scope['id']})")
            if scope.get("packages"):
                print(f"    Packages: {', '.join(scope['packages'])}")
            if scope.get("pipx_packages"):
                pipx_names = [pkg["name"] if isinstance(pkg, dict) else pkg for pkg in scope["pipx_packages"]]
                print(f"    Pipx Packages: {', '.join(pipx_names)}")
            if scope.get("repos"):
                scope_repos = []
                for repo in scope["repos"]:
                    repo_dir = repo["dir"] if repo.get("dir") else repo["slug"].split("/")[-1]
                    repo_info = format_repo_info(repo)
                    scope_repos.append(f"{repo_dir}{repo_info}")
                print(f"    Repos: {', '.join(scope_repos)}")

def install_system_packages(package_list):
    """Update repositories and install a list of system packages."""
    if not package_list:
        return True
    try:
        print(f"[+] Processing system installation for: {', '.join(package_list)}")
        subprocess.run(["sudo", "apt", "update"], check=True)
        env = os.environ.copy()
        env["DEBIAN_FRONTEND"] = "noninteractive"
        subprocess.run(["sudo", "-E", "apt", "install", "-y"] + package_list, env=env, check=True)
        return True
    except subprocess.CalledProcessError as e:
        print(f"[⚠️] Package manager reported a failure: {e}")
        return False

try:
    from InquirerPy import inquirer
    from InquirerPy.base.control import Choice
except ModuleNotFoundError:
    try:
        importlib.metadata.version("InquirerPy")
        os.execv(sys.executable, [sys.executable] + sys.argv)
    except importlib.metadata.PackageNotFoundError:
        pass

    if install_system_packages(["python3-inquirerpy"]):
        print("[✓ Success] python3-inquirerpy installed.\n")
        os.execv(sys.executable, [sys.executable] + sys.argv)
    else:
        print("[⚠️] Please execute manually: sudo apt install python3-inquirerpy")
        sys.exit(1)

def load_json(path):
    if not os.path.exists(path):
        return None

    with open(path, "r") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError as e:
            print(f"[⚠️] Error: Failed to parse '{path}'")
            print(f"[⚠️] {path}:{e.lineno}:{e.colno}: {e.msg}")
            sys.exit(1)

def is_package_installed(package_name):
    try:
        result = subprocess.run(
            ["dpkg-query", "-W", "-f=${Status}", package_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        status = result.stdout.strip()
        if "install ok installed" in status:
            return True
        return False
    except FileNotFoundError:
        print("[⚠️] Error: 'dpkg-query' not found")
        return False

def is_pipx_package_installed(package_name):
    """Check if a pipx package is installed."""
    try:
        result = subprocess.run(
            ["pipx", "list", "--short"],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            return False
        installed = {line.split()[0] for line in result.stdout.splitlines() if line.strip()}
        return package_name in installed
    except FileNotFoundError:
        return False

def build_repo(repo_name, repo_path, tag=None):
    """Execute target compilation recipes based on the repository identity, skipping if already installed."""
    if repo_name in ["linux", "openPCIE"]:
        return

    if repo_name == "libvfio-user":
        if os.path.exists(os.path.join(repo_path, "build", "lib", "libvfio-user.so")):
            print(f"[✓ Skipping] 'libvfio-user' already built in: {repo_path}/build")
            return

    elif repo_name == "verilator":
        check_upstream_update(repo_path, tag)
        verilator_bin = subprocess.run(["which", "verilator"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if verilator_bin.returncode == 0:
            verilator_ver = subprocess.run(["verilator", "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if tag in verilator_ver.stdout:
                print(f"[✓ Skipping] Verilator version {tag} already built and installed")
                return
            else:
                print(f"[!] Current verilator version {verilator_ver.stdout.strip()}")
                print(f"[!] Initiating rebuild to align with version '{tag}'...")
                uninstall_distro("verilator", repo_path)
        else:
            print("[!] Verilator binary not found. Initiating build recipe...")

    elif repo_name == "qemu":
        check_upstream_update(repo_path, tag)
        if is_qemu_vfio_user_supported(tag):
            print(f"[✓ Skipping] 'qemu-system-x86_64' version {tag} with 'vfio-user-pci' & 'mmio-user' support already built and installed")
            return
        else:
            if get_qemu_dirs():
                uninstall_distro("qemu", repo_path)
            print("[!] QEMU status: Initiating build recipe...")

    elif repo_name == "ibisami":
        tx_so = os.path.join(repo_path, "example_tx.so")
        rx_so = os.path.join(repo_path, "example_rx.so")
        if os.path.exists(tx_so) and os.path.exists(rx_so):
            print(f"[✓ Skipping] 'ibisami' already built in: {repo_path}")
            return
    else:
        return

    print(f"[🔧 Build] Starting source compilation for: {repo_name}")
    build_dir = os.path.join(repo_path, "build")

    try:
        if repo_name == "libvfio-user":
            if os.path.exists(build_dir):
                shutil.rmtree(build_dir)
            print("→ Running: 'libvfio-user' meson setup build && meson compile -C build")
            subprocess.run(["meson", "setup", "build", '-Dc_args="-Wno-error=deprecated-declarations"'], cwd=repo_path, check=True)
            subprocess.run(["meson", "compile", "-C", "build"], cwd=repo_path, check=True)

        elif repo_name == "ibisami":
            print("→ Compiling 'ibisami' example_tx.so and example_rx.so...")
            base_cmd = [
                "g++", "-std=c++17", "-m64", "-O2", "-fPIC", "-shared", "-include", "cmath", "-I."
            ]
            src_files = glob.glob(os.path.join(repo_path, "src", "*.cpp"))
            subprocess.run(
                base_cmd + src_files + [os.path.join(repo_path, "example", "example_tx.cpp"), "-o", "example_tx.so"],
                cwd=repo_path, check=True
            )
            subprocess.run(
                base_cmd + src_files + [os.path.join(repo_path, "example", "example_rx.cpp"), "-o", "example_rx.so"],
                cwd=repo_path, check=True
            )

        elif repo_name == "verilator":
            env = os.environ.copy()
            if "VERILATOR_ROOT" in env:
                del env["VERILATOR_ROOT"]
            if os.path.exists(build_dir):
                subprocess.run(["sudo", "rm", "-rf", build_dir], check=True)
            os.makedirs(build_dir)

            print("→ Running Verilator configure pipeline...")
            config_cmd = [
                "cmake",
                "-G", "Ninja", "-Wno-dev",
                "-DCMAKE_BUILD_TYPE=Release",
                "-DCMAKE_INSTALL_PREFIX=/usr/local",
                "-DCFG_CXXFLAGS_PCH_I=-include",
                ".."
            ]
            try:
                subprocess.run(config_cmd, cwd=build_dir, check=True)
            except subprocess.CalledProcessError:
                print("[!] Verilator configuration failed. Clearing old build structures to try clean fallback...")
                if os.path.exists(build_dir):
                    subprocess.run(["sudo", "rm", "-rf", build_dir], check=True)
                os.makedirs(build_dir)
                subprocess.run(config_cmd, cwd=build_dir, check=True)

            cpu_jobs = str(os.cpu_count() or 2)
            print(f"→ Compiling Verilator with Ninja using {cpu_jobs} execution jobs...")

            try:
                subprocess.run(["ninja", "-j", cpu_jobs], cwd=build_dir, check=True)
                subprocess.run(["sudo", "cmake", "--install", "."], cwd=build_dir, check=True)
                subprocess.run(["hash", "-r"], shell=True)

                verilator_ver = subprocess.run(["verilator", "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                if tag in verilator_ver.stdout:
                    print(f"[✓] Verified Verilator version {tag} installation")
                else:
                    print(f"[⚠️] Warning: Verilator version mismatch! Expected: {tag} | Found: {verilator_ver.stdout.strip()}")
            except subprocess.CalledProcessError as e:
                print(f"[⚠️] Error: Failed to compile Verilator: {e}")

        elif repo_name == "qemu":
            build_dir = os.path.join(repo_path, "build")
            if os.path.exists(build_dir):
                subprocess.run(["sudo", "rm", "-rf", build_dir], check=True)
            os.makedirs(build_dir)

            print("→ Running QEMU configure pipeline...")
            config_cmd = [
                "../configure",
                "--prefix=/usr",
                "--enable-kvm",
                "--enable-slirp",
                "--disable-user",
                "--target-list="
                "i386-softmmu,x86_64-softmmu,"      # x86_32 & x86_64 bare-metal emulation
                "arm-softmmu,aarch64-softmmu,"      # arm32 & arm64 bare-metal emulation
                "riscv32-softmmu,riscv64-softmmu"   # riscv32 & riscv64 bare-metal emulation
            ]

            try:
                subprocess.run(config_cmd, cwd=build_dir, check=True)
            except subprocess.CalledProcessError:
                print("[!] QEMU configuration failed. Clearing old build structures to try clean fallback...")
                if os.path.exists(build_dir):
                    subprocess.run(["sudo", "rm", "-rf", build_dir], check=True)
                os.makedirs(build_dir)
                subprocess.run(config_cmd, cwd=build_dir, check=True)

            cpu_jobs = str(os.cpu_count() or 2)
            print(f"→ Compiling QEMU with Ninja using {cpu_jobs} execution jobs...")

            try:
                subprocess.run(["ninja", "-j", cpu_jobs], cwd=build_dir, check=True)
                subprocess.run(["sudo", "-E", "ninja", "install"], cwd=build_dir, check=True)
                subprocess.run(["hash", "-r"], shell=True)

                qemu_ver = get_qemu_system_x86_64_version()
                expected_ver = tag.lstrip('v')
                if qemu_ver == expected_ver:
                    print(f"[✓] Verified QEMU version {expected_ver} installation")
                else:
                    print(f"[⚠️] Warning: QEMU version mismatch! Expected: {expected_ver} | Found: {qemu_ver}")
            except subprocess.CalledProcessError as e:
                    print(f"[⚠️] Error: Failed to compile QEMU: {e}")

        print(f"[✓ Success] Finished compiling {repo_name}")
    except subprocess.CalledProcessError as e:
        print(f"[🗙 Error] Compilation failed for {repo_name}: {e}")

def workspace_setup(project_root_dir):
    blueprint = load_json("prerequisites_config.json")
    if not blueprint:
        print("[⚠️] Error: 'prerequisites_config.json' missing from root directory.")
        sys.exit(1)
    base_requirements = blueprint.get("base_requirements", {})

    config_state = load_json(".configs.json")
    config_meta = None
    parser = argparse.ArgumentParser(description="Workspace Setup Utility (run without args for update menu)")

    uninstall = []
    if config_state:
        config_meta = config_state.get("meta", {})
        config_repos = config_meta.get("repos", []) + config_meta.get("selected_repos", [])
        config_scopes = config_meta.get("selected_scopes", [])
        if get_qemu_dirs():
            uninstall.append("qemu")
        if glob.glob("/usr/local/bin/verilator*"):
            uninstall.append("verilator")

        if uninstall:
            parser.add_argument(
                "--uninstall", choices=uninstall,
                help="Uninstall component."
            )
        parser.add_argument(
            "--remove", choices=["all"] + sorted(config_repos + config_scopes),
            help="Remove repository and packages."
        )
    else:
        parser.add_argument(
            "--setup", action="store_true",
            help="Initialize workspace. You can ignore this choice to setup workspace."
        )
    args = parser.parse_args()

    if config_state:
        if uninstall and args.uninstall == "qemu":
            tools_dir = config_meta.get("clone_tools_directory")
            qemu_path = os.path.join(tools_dir, "qemu")
            uninstall_distro("qemu", qemu_path)
            sys.exit(0)
        if uninstall and args.uninstall == "verilator":
            tools_dir = config_meta.get("clone_tools_directory")
            verilator_path = os.path.join(tools_dir, "verilator")
            uninstall_distro("verilator", verilator_path)
            sys.exit(0)
        if args.remove:
            print(f"[🌲 Agent] Removing {args.remove}...")
            remove_components(project_root_dir, args.remove, blueprint, config_state)
            sys.exit(0)

    print_workspace_manifest(blueprint)

    path_defaults = blueprint.get("default_paths", {})
    default_tools_dir = path_defaults.get("clone_tools_dir", "~/tools")
    default_os_dir = path_defaults.get("clone_os_dir", "~/kernel")
    default_bsp_dir = path_defaults.get("clone_bsp_dir", "~/bsp")
    default_net_dir = path_defaults.get("clone_net_dir", "~/net")
    default_soc_dir = path_defaults.get("clone_soc_dir", "~/soc")

    resolved_tools_dir = os.path.abspath(os.path.expanduser(default_tools_dir))
    resolved_os_dir = os.path.abspath(os.path.expanduser(default_os_dir))
    resolved_bsp_dir = os.path.abspath(os.path.expanduser(default_bsp_dir))
    resolved_net_dir = os.path.abspath(os.path.expanduser(default_net_dir))
    resolved_soc_dir = os.path.abspath(os.path.expanduser(default_soc_dir))

    config_repos = []               # previously selected repos
    config_selections = []          # union of previous menu selections
    config_repo_selections = []     # union of previous menu repo selections
    config_scope_selections = []    # union of previous menu scope selections
    config_tools_dir = default_tools_dir
    config_os_dir = default_os_dir
    config_bsp_dir = default_bsp_dir
    config_net_dir = default_net_dir
    config_soc_dir = default_soc_dir

    if config_state:
        print("[+] Configurations from '.configs.json' are marked for the default setup")
        config_repo_selections = config_meta.get("selected_repos", [])
        config_scope_selections = config_meta.get("selected_scopes", [])
        config_selections = config_repo_selections + config_scope_selections
        if config_repo_selections:
            for repo in config_state["repos"]:
                repo_id = repo.get("id")
                if repo_id in config_repo_selections:
                    config_repos.append(repo)
        config_os_dir = config_meta.get("clone_os_directory", default_os_dir)
        config_bsp_dir = config_meta.get("clone_bsp_directory", default_bsp_dir)
        config_net_dir = config_meta.get("clone_net_directory", default_net_dir)
        config_soc_dir = config_meta.get("clone_soc_directory", default_soc_dir)
        config_tools_dir = config_meta.get("clone_tools_directory", default_tools_dir)

        resolved_os_dir = os.path.abspath(os.path.expanduser(config_os_dir))
        resolved_bsp_dir = os.path.abspath(os.path.expanduser(config_bsp_dir))
        resolved_net_dir = os.path.abspath(os.path.expanduser(config_net_dir))
        resolved_soc_dir = os.path.abspath(os.path.expanduser(config_soc_dir))
        resolved_tools_dir = os.path.abspath(os.path.expanduser(config_tools_dir))

    scopes = blueprint.get("scopes", [])
    menu_choices = [Choice(name=s["name"], value=s, enabled=(s["id"] in config_selections)) for s in scopes]

    selections = inquirer.checkbox(
        message="Select installation options:\nUse SPACE to select, ARROW KEYS to navigate, and ENTER to confirm selection",
        choices=menu_choices,
    ).execute()

    selected_scope_ids = [selection["id"] for selection in selections]
    selected_repos = []
    selected_repo_ids = []

    repos = base_requirements.get("repos", [])
    for repo in selections:
        selected_repos += repo.get("repos", [])
    for repo in selected_repos:
        repo_id = repo.get("id")
        selected_repo_ids.append(repo_id)
        if repo_id in selected_scope_ids:
            selected_scope_ids.remove(repo_id)

    optional_repo_ids = set()
    for repo in (selected_repos + config_repos):
        repo_id = repo.get("id")
        if repo_id and repo_id not in optional_repo_ids:
            repos.append(repo)
            optional_repo_ids.add(repo_id)

    selected_repo_ids = list(set(selected_repo_ids) | set(config_repo_selections))
    selected_scope_ids = list(set(selected_scope_ids) | set(config_scope_selections))
    selected_ids = selected_repo_ids + selected_scope_ids

    if not config_state:
        if any(r.get("type") == "os" for r in repos):
            os_input = inquirer.text(
                message="Specify absolute path to operating system repositories:",
                default=config_os_dir,
            ).execute()
            resolved_os_dir = os.path.abspath(os.path.expanduser(os_input.strip() if os_input.strip() else config_os_dir))

        if any(r.get("type") == "bsp" for r in repos):
            bsp_input = inquirer.text(
                message="Specify absolute path to board support package repositories:",
                default=config_bsp_dir,
            ).execute()
            resolved_bsp_dir = os.path.abspath(os.path.expanduser(bsp_input.strip() if bsp_input.strip() else config_bsp_dir))

        if any(r.get("type") == "soc" for r in repos):
            soc_input = inquirer.text(
                message="Specify absolute path to SoC repositories:",
                default=config_soc_dir,
            ).execute()
            resolved_soc_dir = os.path.abspath(os.path.expanduser(soc_input.strip() if soc_input.strip() else config_soc_dir))

        if any(r.get("type") == "tools" for r in repos):
            tools_input = inquirer.text(
                message="Specify absolute path to tools repositories:",
                default=config_tools_dir,
            ).execute()
            resolved_tools_dir = os.path.abspath(os.path.expanduser(tools_input.strip() if tools_input.strip() else config_tools_dir))

    all_resolved_dirs = {
        "os": resolved_os_dir,
        "bsp": resolved_bsp_dir,
        "net": resolved_net_dir,
        "soc": resolved_soc_dir,
        "tools": resolved_tools_dir
    }
    resolved_dirs = {
        repo_type: path
        for repo_type, path in all_resolved_dirs.items()
        if f"clone_{repo_type}_dir" in path_defaults and path is not None
    }
    final_packages = set(base_requirements.get("packages", []))
    final_repos = {}
    repo_ids = []

    pipx_packages = {}
    for scope in blueprint.get("scopes", []):
        if scope.get("id") in selected_ids:
            for spec in scope.get("pipx_packages", []):
                name = spec["name"]
                if name not in pipx_packages:
                    pipx_packages[name] = {
                        "name": name,
                        "inject": list(dict.fromkeys(spec.get("inject", []))),
                    }
                else:
                    existing = pipx_packages[name]["inject"]
                    existing.extend(pkg for pkg in spec.get("inject", []) if pkg not in existing)

    def add_repos(repo_list):
        for r_entry in repo_list:
            r_id = r_entry.get("id")     # mandatory entry
            r_slug = r_entry.get("slug") # mandatory entry
            r_type = r_entry.get("type")
            r_rdir = r_entry.get("rdir") or resolved_dirs.get(r_type) # mandatory entry
            if not r_id or not r_slug or not r_rdir:
                print(f"\033[91m[🗙 Error] Invalid repository entry (missing mandatory 'id', 'slug', or 'rdir'): {r_entry}\033[0m")
                sys.exit(1)
            r_dir = r_entry.get("dir")
            r_tag = r_entry.get("tag")
            r_branch = r_entry.get("branch")
            r_depth = r_entry.get("clone_depth") or r_entry.get("depth")
            r_url = r_entry.get("upstream_url") or r_entry.get("url")
            r_sparse = r_entry.get("sparse")
            r_patch = r_entry.get("patch")
            r_copy = r_entry.get("copy")
            r_symlink = r_entry.get("symlink")

            if r_id and r_id not in selected_ids:
                repo_ids.append(r_id)

            final_info = {
                "id": r_id,          # unique identifier for the repository
                "dir": r_dir,        # clone destination directory name (if specified), otherwise defaults to repo name
                "rdir": r_rdir,      # clone destination base/root directory based on type (os, bsp, tools)
                "tag": r_tag,        # optional tag reference to align the repository to
                "branch": r_branch,  # optional branch reference to align the repository to
                "depth": r_depth,    # optional clone depth for shallow clones (if specified)
                "url": r_url,        # optional upstream URL for the repository (if specified, overrides default GitHub URL)
                "sparse": r_sparse,  # optional sparse checkout
                "patch": r_patch,    # optional source patch
                "copy": r_copy,      # optional copy files
                "symlink": r_symlink # optional symbolic link
            }
            final_repos[r_slug] = {k: v for k, v in final_info.items() if v is not None}
    add_repos(repos)

    for selection in selections:
        final_packages.update(selection.get("packages", []))

    compiled_config = {
        "meta": {
            **{f"clone_{repo_type}_directory": path for repo_type, path in sorted(resolved_dirs.items())},
            "repos": sorted(repo_ids),
            "selected_repos": sorted(selected_repo_ids),
            "selected_scopes": sorted(selected_scope_ids),
        },
        "packages": sorted(list(final_packages)),
        "pipx_packages": sorted(pipx_packages.values(), key=lambda x: x["name"]),
        "repos": [
            {"slug": r_slug, **r_info}
            for r_slug, r_info in sorted(final_repos.items())
        ],
    }

    with open(".configs.json", "w") as f:
        json.dump(compiled_config, f, indent=2)

    print("Verifying Local Package System State...")
    pkgs_to_install = [pkg for pkg in compiled_config["packages"] if not is_package_installed(pkg)]

    if pkgs_to_install:
        print(f"[+] Missing dependencies detected: {', '.join(pkgs_to_install)}")
        if not install_system_packages(pkgs_to_install):
            print("[⚠️] Package alignment halted due to execution errors")
        else:
            print("[+] Compilation dependency tools are available")

    print("Processing Repositories & Building From Source...")

    for repo_entry in compiled_config["repos"]:
        repo_slug = repo_entry.get("slug")
        repo_id = repo_entry.get("id")
        repo_dir = repo_entry.get("dir")
        repo_root_dir = repo_entry.get("rdir")

        if repo_id and repo_id not in (repo_ids + selected_ids):
            continue

        repo_name = repo_dir if repo_dir else repo_slug.split("/")[-1]
        os.makedirs(repo_root_dir, exist_ok=True)
        repo_path = os.path.join(repo_root_dir, repo_name)
        clone_url = repo_entry.get("url") or f"https://github.com/{repo_slug}.git"
        branch = repo_entry.get("branch")
        tag = repo_entry.get("tag")

        if os.path.exists(repo_path) and os.path.isdir(os.path.join(repo_path, ".git")):
            print(f"[→] Repository '{clone_url}' already downloaded at: {repo_path}")
        else:
            print(f"[→] Downloading: {clone_url} -> {repo_path}")

            repo_depth = repo_entry.get("depth")
            repo_sparse = repo_entry.get("sparse")
            legacy_remote = repo_id == "tfa"

            if repo_sparse and legacy_remote:
                try:
                    branch = branch or "master"
                    subprocess.run(["git", "init", "-b", branch, repo_path], check=True, stdout=subprocess.DEVNULL)
                    subprocess.run(["git", "remote", "add", "origin", clone_url], cwd=repo_path, check=True)
                    subprocess.run(["git", "config", "core.sparseCheckout", "true"], cwd=repo_path, check=True)
                    subprocess.run(["git", "sparse-checkout", "init", "--cone"], cwd=repo_path, check=True, stdout=subprocess.DEVNULL)
                except subprocess.CalledProcessError as e:
                    print(f"[⚠️] Sparse initialization failed: {e}")
                    if os.path.exists(repo_path):
                        shutil.rmtree(repo_path)
                    continue
            else:
                clone_cmd = ["git", "clone"]

                if repo_sparse:
                    clone_cmd += ["--depth", "1", "--filter=blob:none", "--sparse"]
                elif repo_depth:
                    clone_cmd += ["--depth", str(repo_depth)]

                clone_cmd += [clone_url, repo_path]
                try:
                    subprocess.run(clone_cmd, check=True)
                except subprocess.CalledProcessError:
                    print(f"[⚠️] Failed to fetch repository: {repo_path}")
                    continue
            if repo_sparse:
                subprocess.run(["git", "sparse-checkout", "set"] + repo_sparse, cwd=repo_path, check=True)

        tag = repo_entry.get("tag")
        branch = repo_entry.get("branch")
        patch_path = repo_entry.get("patch")
        copy_files = repo_entry.get("copy")
        if patch_path:
            patch_path = os.path.abspath(os.path.join(project_root_dir, patch_path))
            if not os.path.exists(patch_path):
                print(f"[⚠️] Warning: Patch file '{patch_path}' does not exist. Skipping patch application.")
                patch_path = None
        align_repo_state(repo_path, tag=tag, branch=branch, patch_path=patch_path, copy_files=copy_files, project_root=project_root_dir)
        build_repo(repo_name, repo_path, tag=tag)
        verify_symlink(project_root_dir, repo_entry)

    pipx_pkgs_to_install = [pkg for pkg in compiled_config["pipx_packages"] if not is_pipx_package_installed(pkg["name"])]

    if pipx_pkgs_to_install:
        print(f"[+] Missing pipx dependencies detected: {', '.join(p['name'] for p in pipx_pkgs_to_install)}")
        if not install_pipx_packages(pipx_pkgs_to_install, resolved_dirs=resolved_dirs):
            print("[⚠️] Pipx package alignment halted due to execution errors")
        else:
            print("[+] Pipx tools are available")

    if "networking" in selected_scope_ids:
        if os.path.exists("/proc/sys/net/core/bpf_jit_enable"):
            configure_kernel_headers_for_vfio_user_pkt_sniffer()
            configure_wireshark_permissions()
            configure_vfio_user_dissector()
            configure_vfio_user_pkt_sniffer_sudo_exemption(project_root_dir)
        else:
            print("\033[93m[Workspace] Warning: Host kernel eBPF capabilities are disabled. Cannot operate the vfio-user packet sniffer.\033[0m")

    configure_x11_resources()
    setup_kvm_permissions()

    print("[+] Setup completed")
