export type RuntimeState = "STARTING" | "READY" | "SHUTTING_DOWN";

let runtimeState: RuntimeState = "STARTING";

export function getRuntimeState(): RuntimeState {
  return runtimeState;
}

export function markRuntimeReady(): void {
  runtimeState = "READY";
}

export function markRuntimeShuttingDown(): void {
  runtimeState = "SHUTTING_DOWN";
}

/** Test/startup helper; production shutdown must use markRuntimeShuttingDown. */
export function markRuntimeStarting(): void {
  runtimeState = "STARTING";
}
