export interface RenderWranglerResult {
  toml: string;
  hyperdriveConfigured: boolean;
  kvConfigured: boolean;
}

export function renderWranglerConfig(
  rawToml: string,
  hyperdriveId?: string,
  cacheKvId?: string,
): RenderWranglerResult;
