// A static import of a drawing gives its address (and size, when the bundler knows it). Next adds the same declaration to an app; the
// package declares it for its own type check.
declare module "*.svg" {
  const image: {src: string; width?: number; height?: number};
  export default image;
}
