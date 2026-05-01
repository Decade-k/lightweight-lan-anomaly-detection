/*!
 * Local Vue compatibility stub for offline dashboard startup.
 * Replace with the official Vue 3 production build if full Vue runtime is needed.
 */
(function (global) {
    if (global.Vue) {
        return;
    }

    function createApp() {
        return {
            config: { compilerOptions: {} },
            mount: function () {
                return null;
            }
        };
    }

    global.Vue = {
        __isStub: true,
        version: "3.0.0-offline-stub",
        createApp: createApp
    };
})(window);
