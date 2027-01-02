# Chain Link: forward Wayland windows for interactive SSH to paired machines.
if [ -x /usr/lib/ammonite-link/bin/ssh ]; then
    case ":${PATH-}:" in
        *:/usr/lib/ammonite-link/bin:*) ;;
        *)
            PATH="/usr/lib/ammonite-link/bin${PATH:+:$PATH}"
            export PATH
            ;;
    esac
fi
