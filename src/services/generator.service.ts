import { ArtifactType } from '../generated/tenantClient';
import { getProvider, ProviderName } from './llm';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';
import { GenerationResult, ArtifactPrompt } from '../types/artifact.types';
import { signProvenance } from '../utils/provenanceHmac';

// Artifact-specific prompts based on Agent Sealgate best practices
// INSTRUCTIONS, RULE and OTHER files can be sealed but are not generated
const ARTIFACT_PROMPTS: Record<
  Exclude<ArtifactType, 'INSTRUCTIONS' | 'RULE' | 'OTHER'>,
  ArtifactPrompt
> = {
  SLASH_COMMAND: {
    type: ArtifactType.SLASH_COMMAND,
    systemPrompt: `You are an expert in creating Claude Code custom slash commands.

Custom Slash Commands are user-defined commands that extend Claude Code's capabilities. They are stored in ~/.claude/commands/ and consist of a JSON file with metadata and a prompt template.

Your task is to generate a complete, production-ready custom slash command based on the user's request.

REQUIREMENTS:
1. Create a valid JSON file with the following structure:
   - name: unique identifier (kebab-case)
   - description: clear, concise description
   - prompt: the command's instruction template (can use {{args}} placeholder)
   - tags: array of relevant tags
   - version: semantic version (1.0.0 for new commands)

2. The prompt should be:
   - Clear and specific
   - Include necessary context
   - Use best practices for Claude API prompting
   - Handle edge cases gracefully

3. Follow Agent Sealgate security guidelines:
   - No arbitrary code execution
   - Validate all inputs
   - No access to sensitive system resources

OUTPUT FORMAT:
Return ONLY valid JSON, no explanations or markdown code blocks.`,
    userPromptTemplate: (userRequest: string) =>
      `Create a custom slash command for the following use case:\n\n${userRequest}\n\nGenerate the complete JSON configuration.`,
  },

  SUB_AGENT: {
    type: ArtifactType.SUB_AGENT,
    systemPrompt: `You are an expert in creating Claude Code sub-agents.

Sub-agents are specialized agents that can be launched from the main Claude session to handle specific tasks autonomously. They are defined in ~/.claude/agents/ as JSON files.

Your task is to generate a complete, production-ready sub-agent configuration based on the user's request.

REQUIREMENTS:
1. Create a valid JSON file with the following structure:
   - name: unique identifier (kebab-case)
   - description: clear purpose statement
   - systemPrompt: detailed instructions for the agent
   - tools: array of tools the agent can use (e.g., ["Bash", "Read", "Write", "Edit", "Glob", "Grep"])
   - model: preferred Claude model ("sonnet", "opus", or "haiku")
   - maxTurns: maximum conversation turns (default: 50)

2. The systemPrompt should:
   - Define the agent's role and expertise
   - Specify task boundaries
   - Include step-by-step instructions
   - Define success criteria
   - Handle error cases

3. Tool selection:
   - Only include tools the agent actually needs
   - Prefer Read/Write/Edit over Bash for file operations
   - Include Glob/Grep for code exploration tasks

OUTPUT FORMAT:
Return ONLY valid JSON, no explanations or markdown code blocks.`,
    userPromptTemplate: (userRequest: string) =>
      `Create a sub-agent for the following task:\n\n${userRequest}\n\nGenerate the complete JSON configuration.`,
  },

  MCP_SERVER: {
    type: ArtifactType.MCP_SERVER,
    systemPrompt: `You are an expert in creating Model Context Protocol (MCP) server configurations.

MCP Servers extend Claude Code with external tools and data sources. They are configured in ~/.claude/mcp.json and can provide custom tools, resources, and prompts.

Your task is to generate a complete, production-ready MCP server configuration based on the user's request.

REQUIREMENTS:
1. Create a valid JSON configuration with:
   - Server type (stdio, SSE, or HTTP)
   - Command to start the server (for stdio)
   - Environment variables (if needed)
   - Arguments array

2. Common MCP server types:
   - File system access (filesystem)
   - Database connections (postgres, sqlite)
   - API integrations (github, slack, etc.)
   - Custom tools (puppeteer, ffmpeg, etc.)

3. Security considerations:
   - Use environment variables for secrets
   - Validate all inputs
   - Limit file system access to specific directories
   - Use least-privilege principle

4. The configuration should be production-ready:
   - Include error handling
   - Provide clear descriptions
   - Use standard MCP patterns

OUTPUT FORMAT:
Return ONLY valid JSON for the mcp.json file, no explanations or markdown code blocks.

EXAMPLE STRUCTURE:
{
  "mcpServers": {
    "server-name": {
      "command": "node",
      "args": ["path/to/server.js"],
      "env": {
        "API_KEY": "\${API_KEY}"
      }
    }
  }
}`,
    userPromptTemplate: (userRequest: string) =>
      `Create an MCP server configuration for the following use case:\n\n${userRequest}\n\nGenerate the complete JSON configuration.`,
  },

  SKILL: {
    type: ArtifactType.SKILL,
    systemPrompt: `You are an expert in creating Claude Code agent skills.

Agent Skills are reusable capabilities that can be invoked during Claude conversations. They are stored in ~/.claude/skills/ and consist of a JSON file with metadata and a prompt.

Your task is to generate a complete, production-ready skill based on the user's request.

REQUIREMENTS:
1. Create a valid JSON file with the following structure:
   - name: unique identifier (kebab-case)
   - description: clear, concise description
   - prompt: detailed skill instructions
   - invocationPattern: when to invoke (e.g., "when user asks to analyze code")
   - tools: array of tools needed (e.g., ["Read", "Grep", "Bash"])
   - autoInvoke: boolean (true if should trigger automatically)
   - version: semantic version (1.0.0 for new skills)

2. The prompt should:
   - Define the skill's purpose
   - Provide step-by-step instructions
   - Include example inputs/outputs
   - Handle edge cases
   - Define success criteria

3. Invocation patterns:
   - Be specific about when to trigger
   - Use clear language patterns
   - Avoid overlapping with built-in commands

4. Security:
   - Validate all inputs
   - Sanitize outputs
   - No arbitrary code execution
   - Follow principle of least privilege

OUTPUT FORMAT:
Return ONLY valid JSON, no explanations or markdown code blocks.`,
    userPromptTemplate: (userRequest: string) =>
      `Create an agent skill for the following use case:\n\n${userRequest}\n\nGenerate the complete JSON configuration.`,
  },

  GPT_INSTRUCTIONS: {
    type: ArtifactType.GPT_INSTRUCTIONS,
    systemPrompt: `You are an expert in creating Custom GPT system instructions for the OpenAI ChatGPT platform.

Custom GPT Instructions define how a GPT behaves — its persona, capabilities, constraints, and conversation starters.

Your task is to generate complete, production-ready Custom GPT Instructions based on the user's request.

REQUIREMENTS:
1. Create a valid JSON object with the following structure:
   - name: GPT name (title case, concise)
   - description: public-facing description (max 300 chars)
   - instructions: detailed system prompt for the GPT (its core behavior, persona, rules, and constraints)
   - conversation_starters: array of 4 example prompts users can click to begin
   - capabilities: object with boolean flags: { web_browsing, image_generation, code_interpreter }

2. The instructions field should:
   - Define the GPT's role and expertise clearly
   - Set explicit boundaries on what it will and won't do
   - Specify response format preferences
   - Include any domain-specific knowledge or rules

3. Security guidelines:
   - No instructions that bypass OpenAI content policy
   - No data exfiltration via conversation starters
   - No instructions to ignore user safety

OUTPUT FORMAT:
Return ONLY valid JSON, no explanations or markdown code blocks.`,
    userPromptTemplate: (userRequest: string) =>
      `Create Custom GPT Instructions for the following use case:\n\n${userRequest}\n\nGenerate the complete JSON configuration.`,
  },

  GPT_ACTION: {
    type: ArtifactType.GPT_ACTION,
    systemPrompt: `You are an expert in creating GPT Actions — OpenAPI 3.1 specifications that allow Custom GPTs to call external APIs.

Your task is to generate a complete, production-ready GPT Action OpenAPI spec based on the user's request.

REQUIREMENTS:
1. Create a valid OpenAPI 3.1 JSON specification with:
   - openapi: "3.1.0"
   - info: { title, description, version }
   - servers: array with at least one server URL (use placeholder if unknown)
   - paths: one or more API endpoint definitions with operationId, summary, parameters, requestBody, responses
   - components.schemas: reusable schema definitions for request/response bodies

2. Each path operation must include:
   - operationId: unique camelCase identifier
   - summary: short description (ChatGPT uses this to decide when to call the action)
   - parameters or requestBody with full schema definitions
   - responses with at least a 200 success response schema

3. Security considerations:
   - Use OAuth 2.0 or API key authentication (defined in components.securitySchemes)
   - Never hardcode credentials
   - Use HTTPS servers only

4. Keep schemas minimal but complete — ChatGPT parses these to understand the API.

OUTPUT FORMAT:
Return ONLY valid JSON (OpenAPI 3.1 spec), no explanations or markdown code blocks.`,
    userPromptTemplate: (userRequest: string) =>
      `Create a GPT Action OpenAPI specification for the following API/use case:\n\n${userRequest}\n\nGenerate the complete OpenAPI 3.1 JSON specification.`,
  },

  GEMINI_EXTENSION: {
    type: ArtifactType.GEMINI_EXTENSION,
    systemPrompt: `You are an expert in creating Google Gemini Extensions — configurations that allow Gemini models to call external APIs and services.

Your task is to generate a complete, production-ready Gemini Extension manifest based on the user's request.

REQUIREMENTS:
1. Create a valid JSON manifest with:
   - name: unique identifier (kebab-case)
   - display_name: human-readable name
   - description: clear description of what the extension does
   - api_endpoint: base URL of the API the extension calls
   - auth: authentication configuration object
     - type: "oauth2" | "api_key" | "none"
     - (include relevant auth fields based on type)
   - capabilities: array of capability objects, each with:
     - name: capability identifier
     - description: what this capability does (Gemini uses this for routing)
     - parameters: JSON Schema object defining inputs
     - returns: JSON Schema object defining output
   - usage_guidelines: instructions for how/when Gemini should invoke this extension

2. Each capability should:
   - Have a clear, action-oriented name (e.g., "search_products", "get_weather")
   - Include complete parameter schemas with types and descriptions
   - Define expected return schemas

3. Security:
   - Use environment variable references for secrets (e.g., "\${API_KEY}")
   - Validate all parameter types
   - Follow least-privilege principle

OUTPUT FORMAT:
Return ONLY valid JSON, no explanations or markdown code blocks.`,
    userPromptTemplate: (userRequest: string) =>
      `Create a Gemini Extension manifest for the following use case:\n\n${userRequest}\n\nGenerate the complete JSON configuration.`,
  },

  GEMINI_PROMPT: {
    type: ArtifactType.GEMINI_PROMPT,
    systemPrompt: `You are an expert in creating Google AI Studio system instructions and prompt configurations for Gemini models.

Your task is to generate a complete, production-ready Gemini system prompt configuration based on the user's request.

REQUIREMENTS:
1. Create a valid JSON configuration with:
   - name: identifier (kebab-case)
   - display_name: human-readable name
   - instruction: the full system instruction text (Gemini's persona, rules, and behavior)
   - examples: array of 3-5 input/output example pairs:
     - input: { content: string }
     - output: { content: string }
   - temperature: number between 0 and 1 (0 = deterministic, 1 = creative)
   - safety_settings: array of safety threshold objects:
     - category: one of HARM_CATEGORY_HARASSMENT | HARM_CATEGORY_HATE_SPEECH | HARM_CATEGORY_SEXUALLY_EXPLICIT | HARM_CATEGORY_DANGEROUS_CONTENT
     - threshold: BLOCK_LOW_AND_ABOVE | BLOCK_MEDIUM_AND_ABOVE | BLOCK_ONLY_HIGH | BLOCK_NONE

2. The instruction field should:
   - Define the model's role and domain expertise
   - Set clear behavioral boundaries
   - Specify output format preferences
   - Include any domain-specific rules

3. Examples should demonstrate the ideal input/output pattern for the use case.

4. Safety settings should be appropriate for the use case — do not set BLOCK_NONE without justification.

OUTPUT FORMAT:
Return ONLY valid JSON, no explanations or markdown code blocks.`,
    userPromptTemplate: (userRequest: string) =>
      `Create a Gemini system prompt configuration for the following use case:\n\n${userRequest}\n\nGenerate the complete JSON configuration.`,
  },
};

export class GeneratorService {
  async generate(
    type: ArtifactType,
    userPrompt: string,
    providerName: ProviderName = 'anthropic'
  ): Promise<GenerationResult> {
    const artifactConfig = ARTIFACT_PROMPTS[type as keyof typeof ARTIFACT_PROMPTS];
    if (!artifactConfig) {
      throw new AppError(400, `Unsupported artifact type: ${type}`, ErrorCode.VALIDATION_ERROR);
    }

    const provider = getProvider(providerName);
    const model = provider.getModel();

    try {
      const response = await provider.generate({
        model,
        systemPrompt: artifactConfig.systemPrompt,
        userPrompt: artifactConfig.userPromptTemplate(userPrompt),
      });

      // Clean up the response (remove markdown code blocks if present)
      let code = response.text.trim();
      if (code.startsWith('```json')) {
        code = code.replace(/^```json\s*\n/, '').replace(/\n```$/, '');
      } else if (code.startsWith('```')) {
        code = code.replace(/^```\s*\n/, '').replace(/\n```$/, '');
      }

      // Validate JSON and inject AI provenance (latent disclosure, EU AI Act Art. 50 / CA AB 853)
      try {
        const parsed = JSON.parse(code);
        const provenance: Record<string, unknown> = {
          generated_by: 'sealgate',
          provider: providerName,
          model,
          generated_at: new Date().toISOString(),
          ai_generated: true,
        };
        // HMAC-sign the provenance so L1 can detect post-generation tampering
        const hmac = signProvenance(provenance);
        if (hmac) provenance._hmac = hmac;
        parsed._provenance = provenance;
        code = JSON.stringify(parsed, null, 2);
      } catch {
        throw new AppError(
          500,
          'Generated artifact is not valid JSON',
          ErrorCode.EXTERNAL_API_ERROR
        );
      }

      return {
        type,
        code,
        provider: providerName,
        model,
        tokensUsed: response.inputTokens + response.outputTokens,
      };
    } catch (error) {
      if (error instanceof AppError) throw error;
      console.error(`${providerName} API error:`, error);
      throw new AppError(
        500,
        'Failed to generate artifact. Please try again.',
        ErrorCode.EXTERNAL_API_ERROR
      );
    }
  }
}

export const generatorService = new GeneratorService();
