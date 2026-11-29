import { defineFunction } from '@aws-amplify/backend';

export const restApiFunction = defineFunction({
  name: 'cloudchat-rest-api',
  entry: './handler.ts',
  timeoutSeconds: 15,
  environment: {
    APP_NAME: 'CloudChat-Serverless',
    STAGE: 'production',
  },
});
