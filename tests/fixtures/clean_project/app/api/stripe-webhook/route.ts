import Stripe from "stripe";
import { Ratelimit } from "@upstash/ratelimit";
import { Redis } from "@upstash/redis";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY as string);

const ratelimit = new Ratelimit({
  redis: Redis.fromEnv(),
  limiter: Ratelimit.slidingWindow(20, "10 s"),
});

export async function POST(request: Request) {
  const { success } = await ratelimit.limit("stripe-webhook");
  if (!success) {
    return new Response("rate limited", { status: 429 });
  }

  const signature = request.headers.get("stripe-signature") as string;
  const body = await request.text();

  let event;
  try {
    event = stripe.webhooks.constructEvent(
      body,
      signature,
      process.env.STRIPE_WEBHOOK_SECRET as string
    );
  } catch {
    return new Response("invalid signature", { status: 400 });
  }

  return new Response(JSON.stringify({ received: true, type: event.type }), {
    status: 200,
  });
}
