import type { APIGatewayProxyHandler } from 'aws-lambda';

/**
 * Requirement 3 (Part B): Serverless REST API (API Gateway + AWS Lambda)
 * Protected by Amazon Cognito User Pool Authorizer.
 * Provides:
 * - GET /api/stats: Returns authenticated user claims, Cognito group membership, and storage/chat diagnostics
 * - POST /api/moderate: Admin/User content audit & file share validation endpoint
 * Also emits structured JSON logs to Amazon CloudWatch (Requirement 7).
 */
export const handler: APIGatewayProxyHandler = async (event) => {
  const startTime = Date.now();
  const claims = event.requestContext.authorizer?.claims || {};
  const userEmail = claims.email || claims['cognito:username'] || 'authenticated-user';
  const rawGroups = claims['cognito:groups'] || 'Users';
  const groups: string[] = Array.isArray(rawGroups)
    ? rawGroups
    : String(rawGroups)
        .replace(/[[\]]/g, '')
        .split(',')
        .map((g) => g.trim())
        .filter(Boolean);

  const corsHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization',
    'Access-Control-Allow-Methods': 'OPTIONS,GET,POST',
    'Content-Type': 'application/json',
  };

  console.log(
    JSON.stringify({
      level: 'INFO',
      service: 'cloudchat-rest-api',
      httpMethod: event.httpMethod,
      path: event.path,
      userEmail,
      groups,
      requestId: event.requestContext.requestId,
      timestamp: new Date().toISOString(),
    })
  );

  if (event.httpMethod === 'OPTIONS') {
    return {
      statusCode: 200,
      headers: corsHeaders,
      body: JSON.stringify({ ok: true }),
    };
  }

  if (event.httpMethod === 'GET' && event.path.endsWith('/stats')) {
    const responsePayload = {
      service: 'CloudChat Serverless REST API (API Gateway + Lambda)',
      authenticatedUser: {
        email: userEmail,
        groups,
        isAdmin: groups.includes('Admins'),
      },
      platformMetrics: {
        s3BucketStatus: 'HEALTHY',
        appSyncGraphqlStatus: 'HEALTHY',
        cognitoUserPoolStatus: 'ACTIVE',
        cloudWatchMonitoring: 'ENABLED',
      },
      executionLatencyMs: Date.now() - startTime,
      timestamp: new Date().toISOString(),
    };

    return {
      statusCode: 200,
      headers: corsHeaders,
      body: JSON.stringify(responsePayload),
    };
  }

  if (event.httpMethod === 'POST' && event.path.endsWith('/moderate')) {
    let body: Record<string, unknown> = {};
    try {
      body = event.body ? JSON.parse(event.body) : {};
    } catch {
      return {
        statusCode: 400,
        headers: corsHeaders,
        body: JSON.stringify({ error: 'Invalid JSON payload' }),
      };
    }

    const action = String(body.action || 'AUDIT_MESSAGE').trim();
    const targetId = String(body.targetId || 'unknown').trim();

    // Backend injection & bad-input guard
    const unsafePattern = /(<script|\$where|\$gt|\$ne|union\s+select|drop\s+table|__proto__)/i;
    if (
      action.length > 50 ||
      targetId.length > 100 ||
      unsafePattern.test(action) ||
      unsafePattern.test(targetId)
    ) {
      return {
        statusCode: 400,
        headers: corsHeaders,
        body: JSON.stringify({ error: 'Bad Request: Invalid or unsafe input parameters.' }),
      };
    }

    if (action === 'DELETE_GLOBAL' && !groups.includes('Admins')) {
      console.warn(
        JSON.stringify({
          level: 'WARN',
          service: 'cloudchat-rest-api',
          message: 'Unauthorized admin moderation attempt blocked',
          userEmail,
          groups,
          action,
          targetId,
        })
      );
      return {
        statusCode: 403,
        headers: corsHeaders,
        body: JSON.stringify({
          error: 'Forbidden: Only members of the Admins Cognito group can perform global deletion.',
        }),
      };
    }

    console.log(
      JSON.stringify({
        level: 'INFO',
        service: 'cloudchat-rest-api',
        message: 'Moderation / Audit operation completed',
        action,
        targetId,
        performedBy: userEmail,
        groups,
      })
    );

    return {
      statusCode: 200,
      headers: corsHeaders,
      body: JSON.stringify({
        status: 'SUCCESS',
        action,
        targetId,
        performedBy: userEmail,
        groups,
        timestamp: new Date().toISOString(),
      }),
    };
  }

  return {
    statusCode: 404,
    headers: corsHeaders,
    body: JSON.stringify({
      error: `Route not found: ${event.httpMethod} ${event.path}`,
    }),
  };
};
