import * as DropdownMenuPrimitive from '@radix-ui/react-dropdown-menu'
import {MoreHorizontal} from 'lucide-react'
import {Link} from 'react-router-dom'
import {cn} from '../lib/utils'

export type MenuDestination={to:string,label:string,hint?:string}

type NavigationMenuProps={
  /** Visible and accessible name for the menu trigger. */
  label:string
  items:readonly MenuDestination[]
  className?:string
}

/**
 * Accessible secondary-navigation menu built on Radix DropdownMenu.
 *
 * Radix owns roving focus, typeahead, Escape dismissal, outside-click
 * handling and focus return to the trigger. Items are real router links so
 * they keep middle-click and copy-link behaviour. This follows the shadcn/ui
 * dropdown-menu composition rather than introducing a theme package.
 */
export function NavigationMenu({label,items,className}:NavigationMenuProps){
  return <DropdownMenuPrimitive.Root>
    <DropdownMenuPrimitive.Trigger asChild>
      <button type="button" className={cn('icon menu-trigger',className)} aria-label={label}>
        <MoreHorizontal aria-hidden="true"/>
      </button>
    </DropdownMenuPrimitive.Trigger>
    <DropdownMenuPrimitive.Portal>
      <DropdownMenuPrimitive.Content className="menu-content" sideOffset={8} align="end" collisionPadding={12}>
        <DropdownMenuPrimitive.Label className="menu-label">{label}</DropdownMenuPrimitive.Label>
        {items.map(item=><DropdownMenuPrimitive.Item key={item.to} asChild>
          <Link className="menu-item" to={item.to}>
            <span>{item.label}</span>
            {item.hint&&<small>{item.hint}</small>}
          </Link>
        </DropdownMenuPrimitive.Item>)}
      </DropdownMenuPrimitive.Content>
    </DropdownMenuPrimitive.Portal>
  </DropdownMenuPrimitive.Root>
}
