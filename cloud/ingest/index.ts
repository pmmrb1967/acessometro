export default {
  // The report address comes with the next task. Until then nothing exists here.
  fetch(): Response {
    return new Response(null, { status: 404 });
  },
} satisfies ExportedHandler<Env>;
