#!/usr/bin/env python3
import filecmp
import os
import shutil
import subprocess

def check_upstream_update(repo_path, tag):
    """Query remote to notify users if a newer version exists."""
    if not tag:
        return
    try:
        res = subprocess.run(
            ["git", "ls-remote", "--tags", "origin"],
            cwd=repo_path, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True
        )
        tags = set()
        semver_regex = re.compile(r"^v\d+(?:\.\d+){0,2}$")
        for line in res.stdout.splitlines():
            if "refs/tags/" in line:
                tag_name = line.split("refs/tags/")[-1].split("^{}")[0].strip()
                if semver_regex.match(tag_name):
                    tags.add(tag_name)
        if tags:
            def semver_key(t):
                parts = [int(x) for x in t.lstrip('v').split('.')]
                while len(parts) < 3:
                    parts.append(0)
                return parts

            sorted_tags = sorted(tags, key=semver_key)
            latest_tag = sorted_tags[-1]

            if semver_key(latest_tag) > semver_key(tag):
                repo_name = repo_path.split("/")[-1]
                print(f"[🔔 {repo_name} upstream update available] Configured: {tag} | Latest: {latest_tag}")
    except Exception:
        pass

def align_git_identity(repo_path, branch=None):
    """
    Check if git user.email and user.name are configured.
    If missing, set a local identity for the repository.
    """
    if not branch:
        return

    email_check = subprocess.run(
        ["git", "-C", repo_path, "config", "user.email"],
        capture_output=True, text=True
    )

    name_check = subprocess.run(
        ["git", "-C", repo_path, "config", "user.name"],
        capture_output=True, text=True
    )

    if email_check.returncode != 0 or not email_check.stdout.strip():
        subprocess.run(
            ["git", "-C", repo_path, "config", "--local", "user.email", "purple@purple.ca"],
            check=True
        )

    if name_check.returncode != 0 or not name_check.stdout.strip():
        subprocess.run(
            ["git", "-C", repo_path, "config", "--local", "user.name", "Purple"],
            check=True
        )

    if (name_check.returncode != 0 or not name_check.stdout.strip() or
        email_check.returncode != 0 or not email_check.stdout.strip()):
        print("[🌲 Git] user.name and/or user.email were missing. Configured local fallback...")

def apply_patch(repo_path, patch_path, tag=None, branch=None, copy_files=None, project_root=None):
    """Safely and atomically applies a patch and copies custom files to a branch or tag."""
    if not patch_path and not copy_files:
        return True

    target_ref = f"branch '{branch}'" if branch else f"tag '{tag}'"

    try:
        if patch_path:
            if not os.path.exists(patch_path):
                print(f"[⚠️] Warning: Patch file missing on host filesystem: {patch_path}")
                return False

            patch_filename = os.path.basename(patch_path)
            dry_run = subprocess.run(
                ["git", "apply", "--check", patch_path],
                cwd=repo_path, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            if dry_run.returncode != 0:
                print(f"[⚠️] Warning: Dropped patch conflict: {dry_run.stderr.decode().strip()}")
                return False

            subprocess.run(["git", "apply", patch_path], cwd=repo_path, check=True)
            print(f"[✓ Patch] '{patch_filename}' applied to {target_ref}")

        for entry in (copy_files or []):
            src = os.path.join(project_root, entry["src"]) if project_root else entry["src"]
            dst = os.path.join(repo_path, entry["dst"])
            if not os.path.exists(src):
                print(f"[⚠️] Warning: Copy source missing on host filesystem: {src}")
                return False
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            print(f"[✓ Copy] '{entry['src']}' -> '{entry['dst']}'")

        if branch:
            subprocess.run(["git", "add", "."], cwd=repo_path, check=True)
            subprocess.run(
                ["git", "commit", "-m", f"feat: apply {os.path.basename(patch_path or 'custom files')}"],
                cwd=repo_path, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            print(f"[✓ Git] Committed changes to branch {branch}")

        return True

    except subprocess.CalledProcessError as e:
        print(f"[⚠️] Failed to execute patch orchestration task: {e}")
        return False

def align_repo_state(repo_path, tag=None, branch=None, patch_path=None, copy_files=None, project_root=None):
    """Align git workspace targets using low-level plumbing checks, avoiding blind checkouts."""
    if not tag and not branch:
        return
    try:
        status_check = subprocess.run(["git", "status", "--porcelain"], cwd=repo_path, stdout=subprocess.PIPE, text=True)
        is_dirty = bool(status_check.stdout.strip())

        def patch_repo(repo_path, patch_path, tag, branch, copy_files, project_root):
            align_git_identity(repo_path, branch)
            if tag and branch:
                subprocess.run(["git", "checkout", "-b", branch, f"refs/tags/{tag}^{{commit}}"], cwd=repo_path, check=True)
            elif branch:
                target_desc = f"branch '{branch}'"
            else:
                target_desc = f"tag '{tag}'"

            print(f"[🌲 Git] Patching '{repo_path}' {target_desc} from patch '{patch_path}'...")

            apply_patch(repo_path, patch_path, tag, branch, copy_files, project_root)

        def run_checkout(branch):
            if is_dirty:
                subprocess.run(["git", "stash"], cwd=repo_path, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["git", "checkout", branch], cwd=repo_path, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if is_dirty:
                subprocess.run(["git", "stash", "pop"], cwd=repo_path, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        if branch and not tag:
            current_branch = subprocess.run(["git", "branch", "--show-current"], cwd=repo_path, stdout=subprocess.PIPE, text=True).stdout.strip()
            if current_branch == branch:
                print(f"[✓ Git] '{repo_path}' aligned on branch '{branch}'")
                return
            print(f"[🌲 Git] Switching '{repo_path}' to branch '{branch}'")
            run_checkout(branch)
            if patch_path:
                patch_repo(repo_path, patch_path, tag, branch, copy_files, project_root)
            return

        def ensure_tag_fetched(target_tag):
            has_tag = subprocess.run(
                ["git", "rev-parse", "--verify", "-q", f"refs/tags/{target_tag}"],
                cwd=repo_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            ).returncode == 0
            if not has_tag:
                subprocess.run(
                    ["git", "fetch", "--depth=1", "origin", f"refs/tags/{target_tag}:refs/tags/{target_tag}"],
                    cwd=repo_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True
                )

        if tag and not branch:
            ensure_tag_fetched(tag)

            try:
                target_tag_hash = subprocess.run(["git", "rev-parse", f"refs/tags/{tag}^{{commit}}"],
                                                cwd=repo_path, stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
                current_head_hash = subprocess.run(["git", "rev-parse", "HEAD"],
                                                cwd=repo_path, stdout=subprocess.PIPE, text=True, check=True).stdout.strip()

                if current_head_hash == target_tag_hash:
                    print(f"[✓ Git] '{repo_path}' aligned on tag '{tag}'")
                    if patch_path or copy_files:
                        patch_applied = not patch_path or subprocess.run(
                            ["git", "apply", "--reverse", "--check", patch_path],
                            cwd=repo_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                        ).returncode == 0
                        copies_match = all(
                            os.path.exists(os.path.join(repo_path, e["dst"])) and
                            filecmp.cmp(
                                os.path.join(project_root, e["src"]) if project_root else e["src"],
                                os.path.join(repo_path, e["dst"]),
                                shallow=False
                            )
                            for e in (copy_files or [])
                        )
                        if not (patch_applied and copies_match):
                            subprocess.run(["git", "checkout", "--force", f"refs/tags/{tag}"],
                                           cwd=repo_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
                            subprocess.run(["git", "clean", "-fd"],
                                           cwd=repo_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
                            patch_repo(repo_path, patch_path, tag, branch, copy_files, project_root)
                    return
            except subprocess.CalledProcessError:
                pass

            print(f"[🌲 Git] Switching '{repo_path}' to tag '{tag}'...")
            run_checkout(tag)
            if patch_path:
                patch_repo(repo_path, patch_path, tag, branch, copy_files, project_root)
            return

        if tag and branch:
            ensure_tag_fetched(tag)
            branch_check = subprocess.run(["git", "rev-parse", "--verify", branch], cwd=repo_path, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

            if branch_check.returncode == 0:
                current_branch = subprocess.run(["git", "branch", "--show-current"], cwd=repo_path, stdout=subprocess.PIPE, text=True).stdout.strip()

                if current_branch == branch:
                    print(f"[✓ Git] '{repo_path}' aligned on branch '{branch}' at tag '{tag}'")
                    return
                else:
                    print(f"[🌲 Git] Switching '{repo_path}' to branch '{branch}'")
                    run_checkout(branch)
                    return

            print(f"[🌲 Git] Initializing '{repo_path}' branch '{branch}' from tag reference '{tag}'...")
            if is_dirty:
                subprocess.run(["git", "stash"], cwd=repo_path, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            try:
                subprocess.run(["git", "checkout", "-b", branch, f"refs/tags/{tag}^{{commit}}"],
                               cwd=repo_path, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if patch_path or copy_files:
                    apply_patch(repo_path, patch_path, tag, branch, copy_files, project_root)
            except subprocess.CalledProcessError as e:
                print(f"[⚠️] Error: Failed to checkout '{branch}': {e}")

            if is_dirty:
                subprocess.run(["git", "stash", "pop"], cwd=repo_path, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return

    except subprocess.CalledProcessError as e:
        print(f"[⚠️] Warning: Failed git alignment pipeline orchestration task: {e}")
