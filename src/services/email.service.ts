import { sendgrid, EMAIL_CONFIG } from '../config/sendgrid';
import { welcomeEmailTemplate } from '../templates/email/welcome';
import { verificationEmailTemplate } from '../templates/email/verification';
import { passwordResetEmailTemplate } from '../templates/email/passwordReset';

export class EmailService {
  /**
   * Send email using SendGrid
   */
  private async send(to: string, subject: string, html: string, text: string): Promise<void> {
    if (!process.env.SENDGRID_API_KEY) {
      console.warn(`[Email] Would send to ${to}: ${subject} (SendGrid not configured)`);
      return;
    }

    try {
      await sendgrid.send({
        to,
        from: {
          email: EMAIL_CONFIG.fromEmail,
          name: EMAIL_CONFIG.fromName,
        },
        subject,
        html,
        text,
      });

      console.warn(`[Email] Sent to ${to}: ${subject}`);
    } catch (error) {
      console.error('[Email] Failed to send:', error);
      // Don't throw - email failures shouldn't crash the app
    }
  }

  /**
   * Send welcome email
   */
  async sendWelcome(to: string, name: string): Promise<void> {
    const { subject, html, text } = welcomeEmailTemplate(name, to);
    await this.send(to, subject, html, text);
  }

  /**
   * Send email verification
   */
  async sendVerification(to: string, name: string, verificationToken: string): Promise<void> {
    const verificationLink = `${process.env.WEB_URL || 'http://localhost:3000'}/verify-email?token=${verificationToken}`;
    const { subject, html, text } = verificationEmailTemplate(name, verificationLink);
    await this.send(to, subject, html, text);
  }

  /**
   * Send password reset email
   */
  async sendPasswordReset(to: string, name: string, resetToken: string): Promise<void> {
    const resetLink = `${process.env.WEB_URL || 'http://localhost:3000'}/reset-password?token=${resetToken}`;
    const { subject, html, text } = passwordResetEmailTemplate(name, resetLink);
    await this.send(to, subject, html, text);
  }
}

export const emailService = new EmailService();
