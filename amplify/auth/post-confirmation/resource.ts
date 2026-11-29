import { defineFunction } from '@aws-amplify/backend';

export const postConfirmation = defineFunction({
  name: 'post-confirmation',
  entry: './handler.ts',
  timeoutSeconds: 15,
  environment: {
    DEFAULT_GROUP_NAME: 'Users',
  },
});
