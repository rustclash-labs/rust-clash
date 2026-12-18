export function suggestClonedNodeName(
  sourceName: string | null | undefined,
  existingNames?: Iterable<string>,
): string;

export function canManageProxyCard(
  nodeConfig: unknown,
  proxyType?: string | null,
): boolean;

export function resolveExportWithFallback<TPayload>(
  exportFn: (nodeName: string, includeSensitive: boolean) => Promise<TPayload>,
  nodeName: string,
  isForbiddenError: (err: unknown) => boolean,
): Promise<{ payload: TPayload; fellBackToRedacted: boolean }>;
