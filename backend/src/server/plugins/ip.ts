import fp from "fastify-plugin";

export const fastifyIp = fp(async (fastify) => {
  fastify.decorateRequest("realIp", null);
  fastify.addHook("onRequest", async (req) => {
    req.realIp = req.ip;
  });
});
