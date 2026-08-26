import type { ReactNode } from "react";

import { hasClientCapability } from "./registry";
import type { ClientCapabilityId } from "./types";

export function ClientCapabilityGate({
  capability,
  children,
  fallback = null,
}: {
  capability: ClientCapabilityId;
  children: ReactNode;
  fallback?: ReactNode;
}): ReactNode {
  return hasClientCapability(capability) ? children : fallback;
}
