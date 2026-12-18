import { Response, NextFunction } from 'express';
import { AuthenticatedRequest } from '../types';
import { artifactIndexService } from '../services/artifactIndex.service';
import { getTenantClient } from '../config/tenantClient';

/**
 * For public, unauthenticated artifact routes: look the artifact up in the
 * control-plane index and attach its owner's tenant database. Unknown ids
 * leave req.tenantDb unset, which the controllers treat as "not found".
 */
export const resolveArtifactTenant = async (
  req: AuthenticatedRequest,
  _res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const artifactId = String(req.params.artifactId ?? '').replace(/\.svg$/, '');
    const ownerId = artifactId ? await artifactIndexService.findOwner(artifactId) : null;
    if (ownerId) {
      req.tenantDb = await getTenantClient(ownerId);
    }
    next();
  } catch (error) {
    next(error);
  }
};
