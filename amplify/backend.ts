import { defineBackend } from '@aws-amplify/backend';
import { Stack } from 'aws-cdk-lib';
import {
  AuthorizationType,
  CognitoUserPoolsAuthorizer,
  Cors,
  LambdaIntegration,
  RestApi,
} from 'aws-cdk-lib/aws-apigateway';
import {
  Alarm,
  ComparisonOperator,
  Dashboard,
  GraphWidget,
  Metric,
  TreatMissingData,
} from 'aws-cdk-lib/aws-cloudwatch';
import { PolicyStatement } from 'aws-cdk-lib/aws-iam';
import { auth } from './auth/resource';
import { data } from './data/resource';
import { storage } from './storage/resource';
import { restApiFunction } from './functions/rest-api/resource';
import { postConfirmation } from './auth/post-confirmation/resource';

/**
 * Full AWS Amplify Gen 2 Backend Definition
 * Combines:
 * 1. Cognito Auth (Google OAuth + Email)
 * 2. Cognito Groups ("Admins", "Users") + Post Confirmation Lambda Trigger
 * 3. AppSync GraphQL API + API Gateway REST API (both protected by Cognito)
 * 4. Amazon S3 Storage for P2P & Group images and files
 * 5. Amazon CloudWatch Dashboard & Alarms for Monitoring
 */
const backend = defineBackend({
  auth,
  data,
  storage,
  restApiFunction,
  postConfirmation,
});

// Enable USER_PASSWORD_AUTH flow on Cognito App Client for direct SignUp/ConfirmSignUp/InitiateAuth
const { cfnUserPoolClient, cfnIdentityPool } = backend.auth.resources.cfnResources;
cfnUserPoolClient.explicitAuthFlows = [
  'ALLOW_USER_PASSWORD_AUTH',
  'ALLOW_USER_SRP_AUTH',
  'ALLOW_REFRESH_TOKEN_AUTH',
];

// Set public Google OAuth Client ID directly on IdentityPool to avoid CloudFormation token regex failure
cfnIdentityPool.supportedLoginProviders = {
  'accounts.google.com': '627692256709-2dmuti04rmo07hbdt966n2nf59m7i4du.apps.googleusercontent.com',
};

// ============================================================================
// Requirement 3 (Part B): REST API via Amazon API Gateway + Lambda + Cognito
// ============================================================================
const apiStack = backend.createStack('CloudChatRestApiStack');

const restApi = new RestApi(apiStack, 'CloudChatRestApi', {
  restApiName: 'CloudChatRestApi',
  description: 'Cognito-protected Serverless REST API for CloudChat stats and moderation',
  deployOptions: {
    stageName: 'prod',
    metricsEnabled: true,
    loggingLevel: undefined,
  },
  defaultCorsPreflightOptions: {
    allowOrigins: Cors.ALL_ORIGINS,
    allowMethods: Cors.ALL_METHODS,
    allowHeaders: Cors.DEFAULT_HEADERS,
  },
});

const cognitoAuthorizer = new CognitoUserPoolsAuthorizer(apiStack, 'CloudChatCognitoAuthorizer', {
  cognitoUserPools: [backend.auth.resources.userPool],
  authorizerName: 'CognitoUserPoolAuthorizer',
});

const lambdaIntegration = new LambdaIntegration(backend.restApiFunction.resources.lambda);

const apiResource = restApi.root.addResource('api');

// GET /api/stats (Protected by Cognito User Pool)
const statsResource = apiResource.addResource('stats');
statsResource.addMethod('GET', lambdaIntegration, {
  authorizationType: AuthorizationType.COGNITO,
  authorizer: cognitoAuthorizer,
});

// POST /api/moderate (Protected by Cognito User Pool)
const moderateResource = apiResource.addResource('moderate');
moderateResource.addMethod('POST', lambdaIntegration, {
  authorizationType: AuthorizationType.COGNITO,
  authorizer: cognitoAuthorizer,
});

// GET /api/users -> user directory read from Cognito (so every confirmed user is searchable)
const usersResource = apiResource.addResource('users');
usersResource.addMethod('GET', lambdaIntegration, {
  authorizationType: AuthorizationType.COGNITO,
  authorizer: cognitoAuthorizer,
});

// POST /api/users/delete and /api/users/role -> admin only (checked inside the Lambda)
usersResource.addResource('delete').addMethod('POST', lambdaIntegration, {
  authorizationType: AuthorizationType.COGNITO,
  authorizer: cognitoAuthorizer,
});
usersResource.addResource('role').addMethod('POST', lambdaIntegration, {
  authorizationType: AuthorizationType.COGNITO,
  authorizer: cognitoAuthorizer,
});

// POST /api/media/upload-url & POST /api/media/view-urls -> S3 presigned URLs for real image/file sharing
const mediaResource = apiResource.addResource('media');
mediaResource.addResource('upload-url').addMethod('POST', lambdaIntegration, {
  authorizationType: AuthorizationType.COGNITO,
  authorizer: cognitoAuthorizer,
});
mediaResource.addResource('view-urls').addMethod('POST', lambdaIntegration, {
  authorizationType: AuthorizationType.COGNITO,
  authorizer: cognitoAuthorizer,
});

// Grant REST Lambda read/write access to the Amplify S3 bucket for presigned image & file URLs
const mediaBucket = backend.storage.resources.bucket;
backend.restApiFunction.addEnvironment('MEDIA_BUCKET_NAME', mediaBucket.bucketName);
mediaBucket.grantReadWrite(backend.restApiFunction.resources.lambda);

// Let the REST Lambda read and manage Cognito users.
// The pool ARN is not referenced directly (it would create a circular stack dependency
// with the post-confirmation trigger), so the Lambda reads the pool ID from the token's
// "iss" claim, which API Gateway has already verified.
const restLambda = backend.restApiFunction.resources.lambda;
restLambda.addToRolePolicy(
  new PolicyStatement({
    actions: [
      'cognito-idp:ListUsers',
      'cognito-idp:ListUsersInGroup',
      'cognito-idp:AdminDeleteUser',
      'cognito-idp:AdminAddUserToGroup',
      'cognito-idp:AdminRemoveUserFromGroup',
    ],
    resources: [
      `arn:aws:cognito-idp:${Stack.of(restLambda).region}:${Stack.of(restLambda).account}:userpool/*`,
    ],
  })
);

// ============================================================================
// Requirement 7: Monitoring with Amazon CloudWatch (Dashboard + Alarms + Logs)
// ============================================================================
const monitoringStack = backend.createStack('CloudChatMonitoringStack');

const postConfirmLambda = backend.postConfirmation.resources.lambda;

// CloudWatch Alarm 1: REST API Lambda Errors
new Alarm(monitoringStack, 'RestApiLambdaErrorAlarm', {
  alarmName: 'CloudChat-RestApi-Errors-Alarm',
  alarmDescription:
    'Triggers when the CloudChat REST API Lambda encounters >= 1 error in 5 minutes',
  metric: restLambda.metricErrors({
    period: Stack.of(monitoringStack).node.tryGetContext('period') || undefined,
  }),
  threshold: 1,
  evaluationPeriods: 1,
  comparisonOperator: ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
  treatMissingData: TreatMissingData.NOT_BREACHING,
});

// CloudWatch Alarm 2: Post Confirmation Trigger Errors
new Alarm(monitoringStack, 'PostConfirmationLambdaErrorAlarm', {
  alarmName: 'CloudChat-PostConfirmation-Errors-Alarm',
  alarmDescription:
    'Triggers when the Cognito Post Confirmation trigger fails to assign a default group',
  metric: postConfirmLambda.metricErrors(),
  threshold: 1,
  evaluationPeriods: 1,
  comparisonOperator: ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
  treatMissingData: TreatMissingData.NOT_BREACHING,
});

// CloudWatch Dashboard: Unified view of Lambda & API Gateway metrics
const dashboard = new Dashboard(monitoringStack, 'CloudChatMonitoringDashboard', {
  dashboardName: 'CloudChat-Serverless-Monitoring',
});

dashboard.addWidgets(
  new GraphWidget({
    title: 'Lambda Invocations & Errors (REST API & Post Confirmation)',
    left: [restLambda.metricInvocations(), postConfirmLambda.metricInvocations()],
    right: [restLambda.metricErrors(), postConfirmLambda.metricErrors()],
    width: 12,
  }),
  new GraphWidget({
    title: 'Lambda Execution Duration (ms)',
    left: [restLambda.metricDuration(), postConfirmLambda.metricDuration()],
    width: 12,
  }),
  new GraphWidget({
    title: 'API Gateway REST API Requests & 4XX/5XX Errors',
    left: [
      new Metric({
        namespace: 'AWS/ApiGateway',
        metricName: 'Count',
        dimensionsMap: { ApiName: 'CloudChatRestApi' },
        statistic: 'Sum',
      }),
    ],
    right: [
      new Metric({
        namespace: 'AWS/ApiGateway',
        metricName: '4XXError',
        dimensionsMap: { ApiName: 'CloudChatRestApi' },
        statistic: 'Sum',
      }),
      new Metric({
        namespace: 'AWS/ApiGateway',
        metricName: '5XXError',
        dimensionsMap: { ApiName: 'CloudChatRestApi' },
        statistic: 'Sum',
      }),
    ],
    width: 24,
  })
);

// Export REST API metadata into amplify_outputs.json custom block
backend.addOutput({
  custom: {
    REST: {
      [restApi.restApiName]: {
        endpoint: restApi.url,
        region: Stack.of(restApi).region,
      },
    },
  },
});
