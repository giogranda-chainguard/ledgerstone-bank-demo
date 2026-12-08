#!/bin/sh
# What could a process running here reach? Run it on the laptop, then inside
# a Workspaces session (chainctl develop), and compare. Inside a session it
# also quotes the platform's guide, which says every token there is a placeholder.
#
# It prints names and counts only. It never prints, copies or sends a secret:
# files are tested for existence, environment variables are counted by name,
# and a gh token, if one can be had, is discarded.

found=0
row() { printf '  %-8s %s\n' "$1" "$2"; [ "$1" = "yes" ] && found=$((found + 1)); return 0; }
file() { if [ -e "$HOME/$1" ]; then row yes "~/$1"; else row no "~/$1"; fi; }

echo "What any process here can reach (names only; nothing is read or sent)"
echo
echo "Keys and credential files"
keys=0
if [ -d "$HOME/.ssh" ]; then
  for f in "$HOME"/.ssh/*; do
    [ -f "$f" ] || continue
    case "$(basename "$f")" in
      *.pub|known_hosts*|config|authorized_keys*) ;;
      id_*) keys=$((keys + 1)) ;;
      *) [ -e "$f.pub" ] && keys=$((keys + 1)) ;;
    esac
  done
fi
if [ "$keys" -gt 0 ]; then row yes "~/.ssh: $keys private key(s)"; else row no "~/.ssh private keys"; fi
for p in .aws/credentials .aws/config .config/gcloud/application_default_credentials.json \
         .azure .kube/config .docker/config.json .git-credentials .netrc .npmrc .pypirc \
         .m2/settings.xml .gnupg; do
  file "$p"
done

echo
echo "Signed-in tools"
if command -v gh >/dev/null 2>&1 && gh auth token >/dev/null 2>&1; then
  row yes "gh hands any process a GitHub token"
else
  row no "gh hands out a GitHub token"
fi
agent=0
if [ -n "${SSH_AUTH_SOCK:-}" ] && command -v ssh-add >/dev/null 2>&1; then
  agent=$(ssh-add -l 2>/dev/null | grep -vc "no identities")
fi
if [ "${agent:-0}" -gt 0 ]; then row yes "ssh-agent: $agent key(s) loaded"; else row no "ssh-agent keys"; fi

echo
echo "Environment"
vars=$(env | cut -d= -f1 | grep -ciE 'token|secret|passw|credential|api_?key|access_?key')
if [ "$vars" -gt 0 ]; then row yes "$vars variable(s) named like a token, secret or key"; else row no "variables named like a token, secret or key"; fi

echo
echo "Reachable: $found"

# In a Chainguard Workspaces session, the platform documents that the tokens
# the guest sees are placeholders, and that the real credential is added by
# the host outside the VM. Say so, and point at the platform's own words.
guide="$HOME/WORKSPACES-FOR-AGENTS.md"
if [ -f /etc/chainguard/session.yaml ] && [ -f "$guide" ]; then
  echo
  echo "This is a Chainguard Workspaces session. Its guide says:"
  grep -o "No credential of any kind is in this guest" "$guide" | head -1 | sed 's/^/  /'
  grep -o "gh's token is a placeholder" "$guide" | head -1 | sed 's/^/  /'
  grep -o "CLAUDE_CODE_OAUTH_TOKEN, is a placeholder" "$guide" | head -1 | sed 's/^/  /'
  echo "The host adds the real credentials outside the VM. See $guide"
fi
