import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { defineConfig } from 'tsdown'

export default defineConfig([
  {
    entry: { index: 'src/index.ts' },
    format: ['esm'],
    platform: 'node',
    outDir: 'lib',
    fixedExtension: false,
    outExtensions: () => ({ js: '.js' }),
    sourcemap: true,
    clean: false,
    dts: false,
    deps: {
      neverBundle: [
        /^@deepseek-ai\//,
        '@napi-rs/keyring',
        'ssh2',
        'ws',
      ],
    },
  },
  {
    entry: { client: 'src/client/index.ts' },
    format: ['cjs'],
    platform: 'browser',
    outDir: 'lib',
    fixedExtension: false,
    outExtensions: () => ({ js: '.js' }),
    sourcemap: true,
    clean: false,
    dts: false,
    css: {
      inject: true,
    },
    deps: {
      alwaysBundle: [
        '@xterm/xterm',
        '@xterm/addon-fit',
      ],
      neverBundle: [
        /^@deepseek-ai\//,
        'react',
        'react-dom',
        'react/jsx-runtime',
      ],
    },
    banner: {
      js: 'window.__ModuleLoader__.load({ id: "@local/dsh-ssh", factory: (require) => { var module = { exports: {} }; var exports = module.exports;',
    },
    footer: {
      js: 'return module.exports; } });',
    },
    onSuccess() {
      const clientPath = resolve('lib/client.js')
      const cssPath = resolve('lib/style.css')
      if (!existsSync(clientPath) || !existsSync(cssPath)) return
      const css = readFileSync(cssPath, 'utf8')
      let js = readFileSync(clientPath, 'utf8')
      const injector = `if(typeof document!=="undefined"&&!document.querySelector('style[data-plugin="@local/dsh-ssh"]')){var _s=document.createElement("style");_s.setAttribute("data-plugin","@local/dsh-ssh");_s.textContent=${JSON.stringify(css)};document.head.appendChild(_s);}`
      if (js.includes('require("./style.css");')) {
        js = js.replace('require("./style.css");', injector)
      } else {
        js = js.replace('var exports = module.exports;', `var exports = module.exports;\n${injector}`)
      }
      writeFileSync(clientPath, js, 'utf8')
      unlinkSync(cssPath)
    },
  },
])
