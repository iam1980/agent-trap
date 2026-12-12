/** @type {import('next').NextConfig} */
export default {
  // Lets the e2e test build the Edge (middleware.ts) variant without clobbering .next
  distDir: process.env.NEXT_DIST_DIR || '.next',
};
