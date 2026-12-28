import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "工作台",
  version: packageJson.version,
  copyright: `© ${currentYear}`,
  meta: {
    title: "工作台",
    description: "内部工作平台",
  },
};
