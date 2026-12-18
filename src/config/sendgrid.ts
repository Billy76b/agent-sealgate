import sgMail from '@sendgrid/mail';

const SENDGRID_API_KEY = process.env.SENDGRID_API_KEY;

if (SENDGRID_API_KEY) {
  sgMail.setApiKey(SENDGRID_API_KEY);
} else {
  console.warn('⚠️  SENDGRID_API_KEY not configured. Email sending disabled.');
}

export const sendgrid = sgMail;

export const EMAIL_CONFIG = {
  fromEmail: process.env.FROM_EMAIL || 'noreply@example.com',
  fromName: process.env.FROM_NAME || 'Agent Sealgate',
  supportEmail: process.env.SUPPORT_EMAIL || 'support@example.com',
};
