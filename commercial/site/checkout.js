// Checkout links for index.html. The page's own buttons already link to the Polar checkouts (dollars), so people and
// AI tools see them without running scripts; a link here replaces a button's own. A Paystack payment page (rand) set
// here adds a "Pay in rand" button under that plan's; while it is empty there is none.
window.DRGATE_CHECKOUT = {
  pro: { usd: 'https://buy.polar.sh/polar_cl_bKAgTdHRrB9gRFIOs1HJu6AAhrxu8ocN9YDpV1ejQp0', zar: '' },
  team: { usd: 'https://buy.polar.sh/polar_cl_UK5ePgfCN7U8Bjn6iJoUfPzfj3XYDXSQCXoBA28DlFE', zar: '' }
};
