# Chain Link: forward Wayland windows for interactive SSH to paired machines.
if test -x /usr/lib/ammonite-link/bin/ssh; and not contains -- /usr/lib/ammonite-link/bin $PATH
    set -gx PATH /usr/lib/ammonite-link/bin $PATH
end
