const escapeHtml = (s: string) =>
  s.replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string
  );

export const welcomeEmailTemplate = (name: string, _email: string) => {
  const webUrl = process.env.WEB_URL || 'http://localhost:3000';
  const docsUrl = `${webUrl.replace(/\/$/, '')}/api/docs`;
  const support = process.env.SUPPORT_EMAIL || '';
  const who = escapeHtml(name || 'there');
  return {
    subject: 'Welcome to Agent Sealgate',
    html: `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Welcome to Agent Sealgate</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: 0 auto; padding: 20px;">
  <h1 style="font-size: 24px;">Welcome to Agent Sealgate</h1>
  <p>Hi ${who},</p>
  <p>Your account is ready. You can now review and seal agent instruction files, register agents and check signed agent requests.</p>
  <ol style="padding-left: 20px;">
    <li><strong>Get your API key</strong> from your account.</li>
    <li><strong>Review and mint</strong> an instruction file to seal it.</li>
    <li><strong>Register an agent</strong> with its own key, bound to its sealed files.</li>
  </ol>
  <p><a href="${docsUrl}" style="color: #667eea;">Read the API docs</a></p>
  ${support ? `<p>Questions? Write to <a href="mailto:${escapeHtml(support)}" style="color: #667eea;">${escapeHtml(support)}</a>.</p>` : ''}
</body>
</html>
  `,
    text: `
Welcome to Agent Sealgate

Hi ${name || 'there'},

Your account is ready. You can now review and seal agent instruction files, register agents and check signed agent requests.

API docs: ${docsUrl}
${support ? `\nQuestions? Write to ${support}\n` : ''}`.trim(),
  };
};
