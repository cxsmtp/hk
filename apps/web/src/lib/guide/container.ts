import type { GuideBlock } from "./types";

/**
 * A command typed on the machine that runs Hawk AI, for each way it runs (Podman first, then Docker; the one container
 * of the install guide, then deploy/compose.yaml's services): one tab each, with a Copy button per line. ``one`` are
 * the one container's lines with `ENGINE` where `podman` or `docker` goes (its `hawk` runs a command as the application,
 * infra/appliance/rootfs/usr/local/bin/hawk; its name is the install command's hawk-ai); ``compose`` the lines for
 * deploy/compose.yaml, which runs with Docker Compose.
 */
export function onEveryEngine(spec: { one: string[]; compose: string[]; caption?: string; oneNote?: string; composeNote?: string }): GuideBlock {
  const one = (engine: "podman" | "docker") => spec.one.map((line) => line.replace(/\bENGINE\b/g, engine));
  return {
    kind: "commands",
    caption: spec.caption,
    variants: [
      { label: "Podman (one container)", lines: one("podman"), note: spec.oneNote },
      { label: "Docker (one container)", lines: one("docker"), note: spec.oneNote },
      { label: "Docker Compose (deploy/)", lines: spec.compose, note: spec.composeNote },
    ],
  };
}
