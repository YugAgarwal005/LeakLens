import { defineConfig } from 'wxt';

// See https://wxt.dev/api/config for full config options
export default defineConfig({
  modules: ['@wxt-dev/module-react'],
  // LeakLens collects no data — suppress the Firefox AMO data-collection notice
  suppressWarnings: { firefoxDataCollection: true },
  manifest: ({ browser }) => ({
    name: 'LeakLens',
    short_name: 'LeakLens',
    description:
      'Privacy-first, real-time sensitive data protection. Detects and warns before you accidentally expose sensitive information.',
    version: '0.1.0',
    permissions: ['storage', 'activeTab'],
    content_security_policy: {
      extension_pages: "script-src 'self'; object-src 'none'; connect-src 'none';",
    },
    icons: {
      '16': 'icons/icon-16.png',
      '32': 'icons/icon-32.png',
      '48': 'icons/icon-48.png',
      '128': 'icons/icon-128.png',
    },
    action: {
      default_icon: {
        '16': 'icons/icon-16.png',
        '32': 'icons/icon-32.png',
        '48': 'icons/icon-48.png',
        '128': 'icons/icon-128.png',
      },
    },
    ...(browser !== 'firefox'
      ? {
          storage: {
            managed_schema: 'managed_schema.json',
          },
        }
      : {
          // Firefox requires a unique extension ID in browser_specific_settings
          browser_specific_settings: {
            gecko: {
              id: 'leaklens@leaklens.io',
              strict_min_version: '115.0',
            },
          },
        }),
  }),
});
