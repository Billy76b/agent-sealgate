import { User } from '@prisma/client';
import { hashPassword, comparePassword } from '../utils/hash';
import { userService } from './user.service';
import { apiKeyService } from './apiKey.service';
import { neonService } from './neon.service';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';

let decoyHash: Promise<string> | undefined;

export class AuthService {
  /** Register a user. apiKey is returned once and never stored. */
  async register(email: string, password: string): Promise<{ user: User; apiKey: string }> {
    // Check if user already exists
    const existingUser = await userService.findByEmail(email);
    if (existingUser) {
      throw new AppError(409, 'User with this email already exists', ErrorCode.VALIDATION_ERROR);
    }

    // Hash password
    const passwordHash = await hashPassword(password);

    // Create user
    const { user, apiKey } = await userService.create({
      email,
      passwordHash,
    });

    // Provision a per-tenant Neon database branch for the new user
    await neonService.provisionTenant(user.id);

    return { user, apiKey };
  }

  async login(email: string, password: string): Promise<User> {
    // Find user
    const user = await userService.findByEmail(email);
    if (!user) {
      // Do the same work as for a real account, so the reply time doesn't say
      // which emails have one
      decoyHash ??= hashPassword('no-such-account');
      await comparePassword(password, await decoyHash);
      throw new AppError(401, 'Invalid credentials', ErrorCode.UNAUTHORIZED);
    }

    // Verify password
    const isValid = await comparePassword(password, user.passwordHash);
    if (!isValid) {
      throw new AppError(401, 'Invalid credentials', ErrorCode.UNAUTHORIZED);
    }

    return user;
  }

  async validateApiKey(apiKey: string): Promise<User> {
    // Validate format
    if (!apiKeyService.validateFormat(apiKey)) {
      throw new AppError(401, 'Invalid API key format', ErrorCode.UNAUTHORIZED);
    }

    // Find user
    const user = await userService.findByApiKey(apiKey);
    if (!user) {
      throw new AppError(401, 'Invalid API key', ErrorCode.UNAUTHORIZED);
    }

    return user;
  }
}

export const authService = new AuthService();
