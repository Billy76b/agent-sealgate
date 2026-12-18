import { registerSchema, loginSchema, generateSchema } from '../../src/utils/validators';
import { ZodError } from 'zod';

describe('Validators', () => {
  describe('registerSchema', () => {
    it('should validate correct registration data', () => {
      const validData = {
        email: 'test@example.com',
        password: 'SecurePass123!',
      };

      const result = registerSchema.parse(validData);
      expect(result).toEqual(validData);
    });

    it('should reject invalid email', () => {
      const invalidData = {
        email: 'not-an-email',
        password: 'SecurePass123!',
      };

      expect(() => registerSchema.parse(invalidData)).toThrow(ZodError);
    });

    it('should reject weak password', () => {
      const invalidData = {
        email: 'test@example.com',
        password: 'weak',
      };

      expect(() => registerSchema.parse(invalidData)).toThrow(ZodError);
    });

    it('should reject password without uppercase', () => {
      const invalidData = {
        email: 'test@example.com',
        password: 'securepass123!',
      };

      expect(() => registerSchema.parse(invalidData)).toThrow(ZodError);
    });

    it('should reject password without number', () => {
      const invalidData = {
        email: 'test@example.com',
        password: 'SecurePass!',
      };

      expect(() => registerSchema.parse(invalidData)).toThrow(ZodError);
    });
  });

  describe('loginSchema', () => {
    it('should validate correct login data', () => {
      const validData = {
        email: 'test@example.com',
        password: 'anypassword',
      };

      const result = loginSchema.parse(validData);
      expect(result).toEqual(validData);
    });

    it('should reject invalid email', () => {
      const invalidData = {
        email: 'not-an-email',
        password: 'password',
      };

      expect(() => loginSchema.parse(invalidData)).toThrow(ZodError);
    });
  });

  describe('generateSchema', () => {
    it('should validate correct generation request', () => {
      const validData = {
        type: 'SKILL',
        prompt: 'Create a skill to do something useful',
      };

      const result = generateSchema.parse(validData);
      expect(result).toEqual({ ...validData, provider: 'anthropic' });
    });

    it('should accept all valid artifact types', () => {
      const types = ['SLASH_COMMAND', 'SUB_AGENT', 'MCP_SERVER', 'SKILL'];

      types.forEach((type) => {
        const data = { type, prompt: 'Test prompt' };
        expect(() => generateSchema.parse(data)).not.toThrow();
      });
    });

    it('should reject invalid artifact type', () => {
      const invalidData = {
        type: 'INVALID_TYPE',
        prompt: 'Test prompt',
      };

      expect(() => generateSchema.parse(invalidData)).toThrow(ZodError);
    });

    it('should reject short prompt', () => {
      const invalidData = {
        type: 'SKILL',
        prompt: 'short',
      };

      expect(() => generateSchema.parse(invalidData)).toThrow(ZodError);
    });

    it('should reject long prompt', () => {
      const invalidData = {
        type: 'SKILL',
        prompt: 'a'.repeat(5001),
      };

      expect(() => generateSchema.parse(invalidData)).toThrow(ZodError);
    });
  });
});
