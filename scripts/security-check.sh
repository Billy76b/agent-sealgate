#!/bin/bash

# Security check script for Workflow Materializer
# Runs comprehensive security scans

set -e

echo "🔒 Running security checks..."

# 1. npm audit
echo ""
echo "📦 Checking for vulnerable dependencies..."
npm audit --audit-level=moderate || echo "⚠️  Vulnerabilities found in dependencies"

# 2. Semgrep (if installed)
if command -v semgrep &> /dev/null; then
    echo ""
    echo "🔍 Running Semgrep security scan..."
    semgrep --config .semgrep.yml src/ || echo "⚠️  Security issues found by Semgrep"
else
    echo ""
    echo "⏭️  Semgrep not installed, skipping..."
fi

# 3. Check for hardcoded secrets
echo ""
echo "🔑 Checking for hardcoded secrets..."
if grep -r "sk-ant-api" src/ --exclude-dir=node_modules; then
    echo "❌ Found hardcoded API keys!"
    exit 1
fi

if grep -r "password.*=.*['\"]" src/ --exclude-dir=node_modules --exclude="*.test.ts"; then
    echo "⚠️  Found potential hardcoded passwords"
fi

# 4. Check for eval/exec usage
echo ""
echo "💉 Checking for dangerous functions..."
if grep -r "eval(" src/ --exclude-dir=node_modules --exclude="*.test.ts"; then
    echo "❌ Found eval() usage!"
    exit 1
fi

if grep -r "exec(" src/ --exclude-dir=node_modules --exclude="*.test.ts"; then
    echo "⚠️  Found exec() usage - review carefully"
fi

# 5. Check file permissions
echo ""
echo "🔐 Checking file permissions..."
if [ -f ".env" ]; then
    PERM=$(stat -c "%a" .env 2>/dev/null || stat -f "%A" .env 2>/dev/null)
    if [ "$PERM" != "600" ]; then
        echo "⚠️  .env file has insecure permissions: $PERM (should be 600)"
    fi
fi

echo ""
echo "✅ Security checks complete!"
