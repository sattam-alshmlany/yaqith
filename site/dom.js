// Everything is built with textContent, so data can never become markup.
export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value == null) continue;
    key in node ? (node[key] = value) : node.setAttribute(key, value);
  }
  node.append(...children.flat(3).filter((c) => c != null && c !== ""));
  return node;
}
export function shape(tag, attributes, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  if (text != null) node.textContent = text;
  return node;
}
