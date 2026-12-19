<?php

/**
 * Paymos Crypto Payments module for Omeka S 4.x.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace PaymosPayments\Site\BlockLayout;

use Laminas\View\Renderer\PhpRenderer;
use Omeka\Api\Representation\SitePageBlockRepresentation;
use Omeka\Api\Representation\SitePageRepresentation;
use Omeka\Api\Representation\SiteRepresentation;
use Omeka\Entity\SitePageBlock;
use Omeka\Site\BlockLayout\AbstractBlockLayout;
use Omeka\Stdlib\ErrorStore;
use PaymosPayments\Paymos\Catalog;
use PaymosPayments\Paymos\Client;
use PaymosPayments\Paymos\Security;

/**
 * Omeka S 4.x Site Page Block Layout for Paymos Hosted Checkout buttons and payment cards.
 *
 * Security invariants:
 * - Strictly allowlists Hosted Checkout URLs to https://checkout.paymos.io/invoice/{id}
 *   and https://pay.paymos.io/i/{id} on BOTH save (onHydrate) and public render().
 * - Validates optional display currency against Paymos's exact catalog (45 fiats, 4 stablecoins,
 *   and gold-backed XAUT) and decimal precision against Client::validateAmount().
 * - Fails closed (renders empty string) if stored block data fails URL allowlist validation.
 * - Escapes all rendered text and HTML attributes via view escaping helpers.
 */
class PaymosCheckoutBlock extends AbstractBlockLayout
{
    private string $defaultCurrency;
    private string $defaultButtonLabel;

    public function __construct(string $defaultCurrency = 'USD', string $defaultButtonLabel = 'Pay with Paymos')
    {
        $cleanCurrency = strtoupper(trim($defaultCurrency));
        $this->defaultCurrency = Catalog::isSupportedPricingCurrency($cleanCurrency) ? $cleanCurrency : 'USD';

        $cleanLabel = Security::safeSubstr(trim(Security::stripUnsafeControlChars($defaultButtonLabel)), 80);
        $this->defaultButtonLabel = $cleanLabel !== '' ? $cleanLabel : 'Pay with Paymos';
    }

    public function getLabel()
    {
        return 'Paymos Crypto Checkout';
    }

    public function prepareRender(PhpRenderer $view)
    {
        $view->headLink()->appendStylesheet($view->assetUrl('css/paymos-checkout.css', 'PaymosPayments'));
    }

    /**
     * Validate and normalize block data when saved in the Omeka S site page editor.
     */
    public function onHydrate(SitePageBlock $block, ErrorStore $errorStore)
    {
        $raw = $block->getData();
        if (!is_array($raw)) {
            $raw = [];
        }

        $title = isset($raw['title']) && is_string($raw['title'])
            ? Security::safeSubstr(trim(Security::stripUnsafeControlChars($raw['title'])), 120)
            : '';

        $description = isset($raw['description']) && is_string($raw['description'])
            ? Security::safeSubstr(trim(Security::stripUnsafeControlChars($raw['description'])), 500)
            : '';

        $invoiceId = isset($raw['invoice_id']) && is_string($raw['invoice_id'])
            ? trim($raw['invoice_id'])
            : '';

        $checkoutUrl = isset($raw['checkout_url']) && is_string($raw['checkout_url'])
            ? trim($raw['checkout_url'])
            : '';

        $buttonLabel = isset($raw['button_label']) && is_string($raw['button_label'])
            ? Security::safeSubstr(trim(Security::stripUnsafeControlChars($raw['button_label'])), 80)
            : '';

        $rawAmount = isset($raw['amount']) && (is_string($raw['amount']) || is_int($raw['amount']) || is_float($raw['amount']))
            ? trim((string) $raw['amount'])
            : '';

        $rawCurrency = isset($raw['currency']) && is_string($raw['currency'])
            ? strtoupper(trim($raw['currency']))
            : '';

        if ($checkoutUrl !== '' && !Security::isSafeCheckoutUrl($checkoutUrl)) {
            $errorStore->addError(
                'o:block',
                'Paymos checkout URL must strictly match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.'
            );
            $checkoutUrl = '';
        }

        if ($invoiceId !== '') {
            try {
                Security::buildCheckoutUrl($invoiceId);
            } catch (\InvalidArgumentException) {
                $errorStore->addError(
                    'o:block',
                    'Paymos invoice ID must match ^[A-Za-z0-9_-]{1,128}$ without secret prefixes.'
                );
                $invoiceId = '';
            }
        }

        if ($checkoutUrl === '' && $invoiceId === '') {
            $errorStore->addError(
                'o:block',
                'Provide either a valid Paymos invoice ID or a Paymos Hosted Checkout URL.'
            );
        }

        $validatedCurrency = '';
        $validatedAmount = '';
        if ($rawCurrency !== '') {
            if (!Catalog::isSupportedPricingCurrency($rawCurrency)) {
                $errorStore->addError('o:block', 'Selected Paymos display currency is not supported.');
            } else {
                $validatedCurrency = $rawCurrency;
            }
        }

        if ($rawAmount !== '') {
            $effectiveCurrency = $validatedCurrency !== '' ? $validatedCurrency : $this->defaultCurrency;
            try {
                $validatedAmount = Client::validateAmount($rawAmount, $effectiveCurrency);
                $validatedCurrency = $effectiveCurrency;
            } catch (\InvalidArgumentException) {
                $errorStore->addError(
                    'o:block',
                    'Display amount must be a positive canonical decimal matching the selected currency precision.'
                );
            }
        }

        $block->setData([
            'title'        => $title,
            'description'  => $description,
            'invoice_id'   => $invoiceId,
            'checkout_url' => $checkoutUrl,
            'amount'       => $validatedAmount,
            'currency'     => $validatedCurrency,
            'button_label' => $buttonLabel,
        ]);
    }

    /**
     * Render the admin site page block editor fields.
     */
    public function form(
        PhpRenderer $view,
        SiteRepresentation $site,
        ?SitePageRepresentation $page = null,
        ?SitePageBlockRepresentation $block = null
    ) {
        $data = [
            'title'        => $block ? (string) $block->dataValue('title', '') : '',
            'description'  => $block ? (string) $block->dataValue('description', '') : '',
            'invoice_id'   => $block ? (string) $block->dataValue('invoice_id', '') : '',
            'checkout_url' => $block ? (string) $block->dataValue('checkout_url', '') : '',
            'amount'       => $block ? (string) $block->dataValue('amount', '') : '',
            'currency'     => $block ? (string) $block->dataValue('currency', $this->defaultCurrency) : $this->defaultCurrency,
            'button_label' => $block ? (string) $block->dataValue('button_label', $this->defaultButtonLabel) : $this->defaultButtonLabel,
        ];

        return $view->partial('common/block-layout/paymos-checkout-form', [
            'data'            => $data,
            'currencyGroups'  => Catalog::getCurrencySelectValueOptions(),
            'defaultCurrency' => $this->defaultCurrency,
            'defaultLabel'    => $this->defaultButtonLabel,
        ]);
    }

    /**
     * Render the public Omeka S site checkout card/button cleanly and fail-closed.
     */
    public function render(PhpRenderer $view, SitePageBlockRepresentation $block)
    {
        $checkoutUrl = $this->resolveVerifiedCheckoutUrl($block);
        if ($checkoutUrl === null) {
            return '';
        }

        $title = Security::safeSubstr(
            trim(Security::stripUnsafeControlChars((string) $block->dataValue('title', ''))),
            120
        );
        $description = Security::safeSubstr(
            trim(Security::stripUnsafeControlChars((string) $block->dataValue('description', ''))),
            500
        );

        $rawLabel = (string) $block->dataValue('button_label', '');
        $buttonLabel = Security::safeSubstr(trim(Security::stripUnsafeControlChars($rawLabel)), 80);
        if ($buttonLabel === '') {
            $buttonLabel = $this->defaultButtonLabel;
        }

        $displayAmount = '';
        $displayCurrency = strtoupper(trim((string) $block->dataValue('currency', '')));
        $rawAmount = trim((string) $block->dataValue('amount', ''));

        if ($displayCurrency !== '' && !Catalog::isSupportedPricingCurrency($displayCurrency)) {
            $displayCurrency = '';
        }
        if ($rawAmount !== '') {
            $effectiveCurrency = $displayCurrency !== '' ? $displayCurrency : $this->defaultCurrency;
            try {
                $displayAmount = Client::validateAmount($rawAmount, $effectiveCurrency);
                $displayCurrency = $effectiveCurrency;
            } catch (\InvalidArgumentException) {
                $displayAmount = '';
                $displayCurrency = '';
            }
        }

        return $view->partial('common/block-layout/paymos-checkout', [
            'checkoutUrl' => $checkoutUrl,
            'title'       => $title,
            'description' => $description,
            'amount'      => $displayAmount,
            'currency'    => $displayCurrency,
            'buttonLabel' => $buttonLabel,
        ]);
    }

    public function getFulltextText(PhpRenderer $view, SitePageBlockRepresentation $block)
    {
        $parts = [];
        $title = trim(Security::stripUnsafeControlChars((string) $block->dataValue('title', '')));
        if ($title !== '') {
            $parts[] = $title;
        }
        $description = trim(Security::stripUnsafeControlChars((string) $block->dataValue('description', '')));
        if ($description !== '') {
            $parts[] = $description;
        }

        return implode("\n", $parts);
    }

    private function resolveVerifiedCheckoutUrl(SitePageBlockRepresentation $block): ?string
    {
        $explicitUrl = trim((string) $block->dataValue('checkout_url', ''));
        if ($explicitUrl !== '') {
            return Security::isSafeCheckoutUrl($explicitUrl) ? $explicitUrl : null;
        }

        $invoiceId = trim((string) $block->dataValue('invoice_id', ''));
        if ($invoiceId !== '') {
            try {
                return Security::buildCheckoutUrl($invoiceId);
            } catch (\InvalidArgumentException) {
                return null;
            }
        }

        return null;
    }
}
