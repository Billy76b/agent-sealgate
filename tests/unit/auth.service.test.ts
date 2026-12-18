import { authService } from '../../src/services/auth.service';
import { userService } from '../../src/services/user.service';
import { AppError } from '../../src/middleware/errorHandler';
import { hashPassword, comparePassword } from '../../src/utils/hash';

// Mock dependencies
jest.mock('../../src/services/user.service');
jest.mock('../../src/utils/hash');
jest.mock('../../src/services/neon.service', () => ({
  neonService: { provisionTenant: jest.fn().mockResolvedValue(undefined) },
}));

describe('AuthService', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe('register', () => {
    it('should register a new user successfully', async () => {
      const email = 'test@example.com';
      const password = 'SecurePass123!';
      const hashedPassword = 'hashedPassword';

      (userService.findByEmail as jest.Mock).mockResolvedValue(null);
      (hashPassword as jest.Mock).mockResolvedValue(hashedPassword);
      (userService.create as jest.Mock).mockResolvedValue({
        user: {
          id: '1',
          email,
          passwordHash: hashedPassword,
          apiKeyHash: 'hash',
          apiKeyPrefix: 'sg_test1234',
          emailVerified: false,
          createdAt: new Date(),
          updatedAt: new Date(),
        },
        apiKey: 'sg_test123',
      });

      const result = await authService.register(email, password);

      expect(userService.findByEmail).toHaveBeenCalledWith(email);
      expect(hashPassword).toHaveBeenCalledWith(password);
      expect(userService.create).toHaveBeenCalledWith({
        email,
        passwordHash: hashedPassword,
      });
      expect(result.user.email).toBe(email);
      expect(result.apiKey).toBe('sg_test123');
    });

    it('should throw error if user already exists', async () => {
      const email = 'existing@example.com';
      const password = 'SecurePass123!';

      (userService.findByEmail as jest.Mock).mockResolvedValue({
        id: '1',
        email,
      });

      await expect(authService.register(email, password)).rejects.toThrow(AppError);
      await expect(authService.register(email, password)).rejects.toThrow(
        'User with this email already exists'
      );
    });
  });

  describe('login', () => {
    it('should login user with valid credentials', async () => {
      const email = 'test@example.com';
      const password = 'SecurePass123!';
      const user = {
        id: '1',
        email,
        passwordHash: 'hashedPassword',
        apiKey: 'sg_test123',
        emailVerified: false,
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      (userService.findByEmail as jest.Mock).mockResolvedValue(user);
      (comparePassword as jest.Mock).mockResolvedValue(true);

      const result = await authService.login(email, password);

      expect(userService.findByEmail).toHaveBeenCalledWith(email);
      expect(result.email).toBe(email);
    });

    it('should throw error if user not found', async () => {
      const email = 'notfound@example.com';
      const password = 'SecurePass123!';

      (userService.findByEmail as jest.Mock).mockResolvedValue(null);

      await expect(authService.login(email, password)).rejects.toThrow(AppError);
      await expect(authService.login(email, password)).rejects.toThrow('Invalid credentials');
    });

    it('should throw error if password is incorrect', async () => {
      const email = 'test@example.com';
      const password = 'WrongPassword';
      const user = {
        id: '1',
        email,
        passwordHash: 'hashedPassword',
      };

      (userService.findByEmail as jest.Mock).mockResolvedValue(user);
      (comparePassword as jest.Mock).mockResolvedValue(false);

      await expect(authService.login(email, password)).rejects.toThrow(AppError);
    });
  });

  describe('validateApiKey', () => {
    it('should validate correct API key', async () => {
      const apiKey = 'sg_test123';
      const user = {
        id: '1',
        email: 'test@example.com',
        apiKeyPrefix: 'sg_test1234',
      };

      (userService.findByApiKey as jest.Mock).mockResolvedValue(user);

      const result = await authService.validateApiKey(apiKey);

      expect(userService.findByApiKey).toHaveBeenCalledWith(apiKey);
      expect(result.id).toBe('1');
    });

    it('should throw error for invalid API key format', async () => {
      const apiKey = 'invalid_key';

      await expect(authService.validateApiKey(apiKey)).rejects.toThrow(AppError);
      await expect(authService.validateApiKey(apiKey)).rejects.toThrow('Invalid API key format');
    });

    it('should throw error for non-existent API key', async () => {
      const apiKey = 'sg_nonexistent';

      (userService.findByApiKey as jest.Mock).mockResolvedValue(null);

      await expect(authService.validateApiKey(apiKey)).rejects.toThrow(AppError);
      await expect(authService.validateApiKey(apiKey)).rejects.toThrow('Invalid API key');
    });
  });
});
