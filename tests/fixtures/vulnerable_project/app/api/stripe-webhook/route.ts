import { supabase } from "../../../src/lib/supabaseClient";

export async function POST(request: Request) {
  const event = await request.json();

  if (event.type === "checkout.session.completed") {
    await supabase
      .from("profiles")
      .update({ stripe_customer_id: event.data.object.customer })
      .eq("user_id", event.data.object.client_reference_id);
  }

  return new Response("ok", { status: 200 });
}
