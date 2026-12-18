export const verificationEmailTemplate = (name: string, verificationLink: string) => ({
  subject: 'Verify your email address',
  html: `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: 0 auto; padding: 20px;">
  <div style="background: #667eea; color: white; padding: 30px; border-radius: 10px 10px 0 0; text-align: center;">
    <h1 style="margin: 0; font-size: 24px;">Verify Your Email</h1>
  </div>

  <div style="background: white; padding: 30px; border: 1px solid #e1e8ed; border-top: none; border-radius: 0 0 10px 10px;">
    <p style="font-size: 16px; margin-bottom: 20px;">Hi ${name || 'there'},</p>

    <p style="margin-bottom: 25px;">
      Please verify your email address to activate your Agent Sealgate account and start generating artifacts.
    </p>

    <div style="text-align: center; margin: 30px 0;">
      <a href="${verificationLink}" style="background: #667eea; color: white; padding: 14px 32px; text-decoration: none; border-radius: 6px; display: inline-block; font-weight: 600; font-size: 16px;">Verify Email Address</a>
    </div>

    <p style="margin-top: 30px; padding-top: 20px; border-top: 1px solid #e1e8ed; font-size: 14px; color: #657786;">
      If you didn't create an account, you can safely ignore this email.
    </p>

    <p style="font-size: 14px; color: #657786; margin-top: 15px;">
      Or copy and paste this link into your browser:<br>
      <a href="${verificationLink}" style="color: #667eea; word-break: break-all;">${verificationLink}</a>
    </p>
  </div>

  <div style="text-align: center; padding: 20px; color: #8899a6; font-size: 12px;">
    <p style="margin: 0;">This link will expire in 24 hours.</p>
  </div>
</body>
</html>
  `,
  text: `
Verify Your Email

Hi ${name || 'there'},

Please verify your email address to activate your Agent Sealgate account.

Click here to verify: ${verificationLink}

This link will expire in 24 hours.

If you didn't create an account, you can safely ignore this email.
  `.trim(),
});
