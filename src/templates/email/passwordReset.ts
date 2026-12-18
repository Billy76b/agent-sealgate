export const passwordResetEmailTemplate = (name: string, resetLink: string) => ({
  subject: 'Reset your Agent Sealgate password',
  html: `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: 0 auto; padding: 20px;">
  <div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 10px 10px 0 0; text-align: center;">
    <h1 style="margin: 0; font-size: 24px;">Reset Your Password</h1>
  </div>

  <div style="background: white; padding: 30px; border: 1px solid #e1e8ed; border-top: none; border-radius: 0 0 10px 10px;">
    <p style="font-size: 16px; margin-bottom: 20px;">Hi ${name || 'there'},</p>

    <p style="margin-bottom: 25px;">
      We received a request to reset your Agent Sealgate password. Click the button below to choose a new password.
    </p>

    <div style="text-align: center; margin: 30px 0;">
      <a href="${resetLink}" style="background: #667eea; color: white; padding: 14px 32px; text-decoration: none; border-radius: 6px; display: inline-block; font-weight: 600; font-size: 16px;">Reset Password</a>
    </div>

    <p style="margin-top: 25px; padding-top: 20px; border-top: 1px solid #e1e8ed; font-size: 14px; color: #657786;">
      This link expires in <strong>1 hour</strong>. If you didn't request a password reset, you can safely ignore this email — your password won't change.
    </p>

    <p style="font-size: 14px; color: #657786; margin-top: 15px;">
      Or copy and paste this link into your browser:<br>
      <a href="${resetLink}" style="color: #667eea; word-break: break-all;">${resetLink}</a>
    </p>
  </div>

  <div style="text-align: center; padding: 20px; color: #8899a6; font-size: 12px;">
    <p style="margin: 0;">Agent Sealgate · Verified AI Artifact Infrastructure</p>
  </div>
</body>
</html>
  `,
  text: `
Reset Your Password

Hi ${name || 'there'},

Click the link below to reset your Agent Sealgate password (expires in 1 hour):

${resetLink}

If you didn't request this, ignore this email.

The Agent Sealgate Team
  `.trim(),
});
